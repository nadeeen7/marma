"""Mobile APK static API discovery and hardcoded-secret extraction via androguard.

SAFETY & AUTHORIZATION NOTE:
    This module performs PURE STATIC ANALYSIS on uploaded APK bytes in memory
    (using ``androguard``). It never executes or installs the APK and never
    makes any outbound network requests. Because no live target traffic is sent,
    this step does NOT require the live-target authorization gate or host scope
    lock enforced by ``run_discovery`` (Phase 18). Discovered URLs/paths are
    returned as unverified candidates for explicit user review before saving.
"""

from __future__ import annotations

import hashlib
import re
import zipfile
from dataclasses import dataclass, field
from io import BytesIO
from urllib.parse import urlsplit

from androguard.core.apk import APK
from androguard.core.dex import DEX
from sqlalchemy.orm import Session

from app.db.models import (
    CheckResult,
    CheckResultStatus,
    Confidence,
    Finding,
    Scan,
    ScanStatus,
    Severity,
    Target,
)
from engine.discovery.common import normalize_discovered_path

# APKs bundle compiled DEX bytecode, native libraries, and assets, so we allow a
# larger upload ceiling (150 MB) than the 10 MB limit used for text API specs.
MAX_APK_BYTES = 150 * 1024 * 1024  # 150 MB

_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
_API_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])(/(?:api|v\d+|graphql|auth|oauth|users|admin|internal)"
    r"(?:/[A-Za-z0-9_.\-{}:]+)*)"
)
_STATIC_ASSET_RE = re.compile(
    r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|webp|xml|html)$",
    re.IGNORECASE,
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    (
        "Private Key Header",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "Hardcoded API Secret",
        re.compile(
            r"(?i)(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|auth[_-]?token)"
            r"\s*[:=]\s*['\"]?([A-Za-z0-9\-_]{12,})['\"]?"
        ),
    ),
)

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


class ApkAnalysisError(ValueError):
    """Raised when an uploaded APK is oversized, malformed, or unparseable."""


@dataclass(slots=True)
class ApkCandidateEndpoint:
    method: str
    path: str
    source: str = "apk_static_analysis"
    summary: str | None = None


@dataclass(slots=True)
class ApkSecretFinding:
    kind: str
    masked_preview: str
    location: str = "classes.dex"
    severity: str = "info"


@dataclass(slots=True)
class ApkAnalysisResult:
    package_name: str | None = None
    permissions: list[str] = field(default_factory=list)
    exported_components: list[str] = field(default_factory=list)
    cleartext_traffic_permitted: bool | None = None
    candidate_base_urls: list[str] = field(default_factory=list)
    candidate_endpoints: list[ApkCandidateEndpoint] = field(default_factory=list)
    secret_findings: list[ApkSecretFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _mask_secret(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) <= 8:
        return "[REDACTED]"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def _extract_network_security_cleartext(apk_bytes: bytes) -> bool | None:
    try:
        with zipfile.ZipFile(BytesIO(apk_bytes)) as zf:
            for name in zf.namelist():
                if name.endswith("network_security_config.xml"):
                    raw = zf.read(name).decode("utf-8", errors="ignore")
                    if 'cleartextTrafficPermitted="true"' in raw:
                        return True
                    if 'cleartextTrafficPermitted="false"' in raw:
                        return False
    except zipfile.BadZipFile:
        return None
    return None


def analyze_apk_bytes(apk_bytes: bytes) -> ApkAnalysisResult:
    """Statically analyze an uploaded APK byte payload with androguard."""
    if len(apk_bytes) > MAX_APK_BYTES:
        raise ApkAnalysisError(
            f"APK size ({len(apk_bytes)} bytes) exceeds maximum allowed ({MAX_APK_BYTES} bytes)."
        )
    if not apk_bytes:
        raise ApkAnalysisError("Uploaded APK file is empty.")

    try:
        apk = APK(apk_bytes, raw=True)
    except Exception as exc:
        raise ApkAnalysisError(f"Failed to parse APK archive: {exc}") from exc

    result = ApkAnalysisResult(
        package_name=apk.get_package() or None,
        permissions=sorted(set(apk.get_permissions() or [])),
        cleartext_traffic_permitted=_extract_network_security_cleartext(apk_bytes),
    )

    # Extract exported components from AndroidManifest.xml if available.
    try:
        manifest_xml = apk.get_android_manifest_xml()
        if manifest_xml is not None:
            exported: list[str] = []
            for tag in ("activity", "service", "receiver", "provider"):
                for elem in manifest_xml.iter(tag):
                    exp_val = elem.attrib.get(f"{_ANDROID_NS}exported") or elem.attrib.get(
                        "exported"
                    )
                    comp_name = elem.attrib.get(f"{_ANDROID_NS}name") or elem.attrib.get("name")
                    if str(exp_val).lower() == "true" and comp_name:
                        exported.append(f"{tag}:{comp_name}")
            result.exported_components = sorted(set(exported))
    except Exception as exc:
        result.warnings.append(f"Could not inspect exported manifest components: {exc}")

    # Extract string constants from all DEX files.
    strings: set[str] = set()
    try:
        for dex_bytes in apk.get_all_dex():
            dex = DEX(dex_bytes)
            for s in dex.get_strings():
                if isinstance(s, bytes):
                    s = s.decode("utf-8", errors="ignore")
                if isinstance(s, str) and s.strip():
                    strings.add(s.strip())
    except Exception as exc:
        result.warnings.append(f"DEX string extraction warning: {exc}")

    base_urls: set[str] = set()
    seen_paths: set[str] = set()
    seen_secrets: set[tuple[str, str]] = set()

    for text in strings:
        for url_match in _URL_RE.finditer(text):
            raw_url = url_match.group(0).rstrip(".,;\"')")
            parsed = urlsplit(raw_url)
            if parsed.scheme in {"http", "https"} and parsed.netloc:
                base_urls.add(f"{parsed.scheme}://{parsed.netloc}")
                if parsed.path and parsed.path != "/" and not _STATIC_ASSET_RE.search(parsed.path):
                    norm = normalize_discovered_path(parsed.path)
                    if norm not in seen_paths:
                        seen_paths.add(norm)
                        result.candidate_endpoints.append(
                            ApkCandidateEndpoint(
                                method="GET",
                                path=norm,
                                summary=f"Extracted from APK URL ({parsed.netloc})",
                            )
                        )

        for path_match in _API_PATH_RE.finditer(text):
            raw_path = path_match.group(1)
            if _STATIC_ASSET_RE.search(raw_path):
                continue
            norm = normalize_discovered_path(raw_path)
            if norm not in seen_paths:
                seen_paths.add(norm)
                result.candidate_endpoints.append(
                    ApkCandidateEndpoint(
                        method="GET",
                        path=norm,
                        summary="Extracted from APK DEX string constant",
                    )
                )

        for kind, pattern in _SECRET_PATTERNS:
            for sec_match in pattern.finditer(text):
                matched = sec_match.group(1) if sec_match.lastindex else sec_match.group(0)
                preview = _mask_secret(matched)
                key = (kind, preview)
                if key not in seen_secrets:
                    seen_secrets.add(key)
                    result.secret_findings.append(
                        ApkSecretFinding(kind=kind, masked_preview=preview)
                    )

    result.candidate_base_urls = sorted(base_urls)
    return result


def store_apk_static_findings(
    db: Session,
    target: Target,
    analysis: ApkAnalysisResult,
) -> list[Finding]:
    """Persist APK hardcoded-secret findings as informational check results on the target."""
    scan = Scan(
        target_id=target.id,
        status=ScanStatus.COMPLETED,
        config={"source": "apk_static_analysis", "package_name": analysis.package_name},
        totals={
            "passed": 0 if analysis.secret_findings else 1,
            "finding": len(analysis.secret_findings),
            "skipped": 0,
            "failed": 0,
        },
    )
    db.add(scan)
    db.flush()

    if not analysis.secret_findings:
        db.add(
            CheckResult(
                scan_id=scan.id,
                check_id="apk_static_analysis",
                status=CheckResultStatus.PASSED,
            )
        )
        db.commit()
        return []

    created: list[Finding] = []
    for sec in analysis.secret_findings:
        cr = CheckResult(
            scan_id=scan.id,
            check_id="apk_static_analysis",
            status=CheckResultStatus.FINDING,
        )
        db.add(cr)
        db.flush()
        fp_src = f"apk_static_analysis|{target.id}|{sec.kind}|{sec.masked_preview}"
        finding = Finding(
            scan_id=scan.id,
            check_result_id=cr.id,
            check_id="apk_static_analysis",
            title=f"Hardcoded {sec.kind} in APK ({sec.location})",
            severity=Severity.INFO,
            confidence=Confidence.MEDIUM,
            owasp_category="M1:2024",
            cwe="CWE-798",
            description=(
                f"Static analysis of uploaded APK ({analysis.package_name or 'unknown'}) "
                f"detected a potential {sec.kind}: {sec.masked_preview}."
            ),
            remediation=(
                "Remove hardcoded credentials/keys from the mobile client binary and fetch "
                "short-lived tokens from a backend service."
            ),
            fingerprint=hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:32],
        )
        db.add(finding)
        created.append(finding)

    db.commit()
    return created

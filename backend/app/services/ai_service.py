"""AI explanation service with swappable providers (Ollama default, optional Anthropic).

ARCHITECTURAL RULE:
    AI is NEVER part of vulnerability detection, regardless of provider.
    It only runs AFTER a deterministic security check has already produced a Finding.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, Literal, Protocol

import httpx
from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models import Confidence, Evidence, Finding, Target
from app.services.ollama_manager import ensure_ollama_running
from app.services.patch_verifier import verify_fix_patch
from engine.http_client import redact_headers, redact_url, truncate_body

logger = logging.getLogger("marma.ai")

LOW_CONFIDENCE_MESSAGE = (
    "Confidence too low for a reliable AI explanation — please review the evidence manually."
)

_BEARER_IN_TEXT_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9\-._~+/]+=*"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"
)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)
_AI_BODY_CHAR_LIMIT = 512
_AI_MAX_EVIDENCE_ITEMS = 2
_RELEVANT_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "origin",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "server",
        "x-powered-by",
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "cache-control",
        "content-type",
        "www-authenticate",
        "location",
    }
)
_FLIGHT_GUARD = threading.Lock()
_FLIGHT_LOCKS: dict[str, threading.Lock] = {}


@contextmanager
def _single_flight(key: str) -> Iterator[None]:
    """Serialize concurrent identical AI requests so duplicates reuse the first result."""
    with _FLIGHT_GUARD:
        lock = _FLIGHT_LOCKS.setdefault(key, threading.Lock())
    with lock:
        yield


class AIProviderError(RuntimeError):
    """Base error for AI explanation failures."""


class AIProviderUnavailableError(AIProviderError):
    """Raised when the configured AI provider cannot be reached."""


class AIInvalidOutputError(AIProviderError):
    """Raised when the model fails to return valid structured JSON."""


class AIProviderConfigError(AIProviderError):
    """Raised when the selected AI provider is misconfigured."""


_INFRA_CONFIG_CHECKS = frozenset(
    {
        "security_headers",
        "cors",
        "rate_limit",
        "http_methods",
    }
)


def classify_fix_category(check_id: str | None) -> Literal["infra_config", "application_logic"]:
    """Classify a check_id into 'infra_config' vs 'application_logic' for fix generation."""
    base_id = (check_id or "").split(":", 1)[0].strip().lower()
    if base_id in _INFRA_CONFIG_CHECKS:
        return "infra_config"
    return "application_logic"


_SENTENCE_BOUNDARY_RE = re.compile(r"(?<=[.!?])\s+")


class AIExplanationContent(BaseModel):
    """Structured explanation schema shared across all AI providers."""

    in_one_sentence: str
    why_it_matters: str
    how_it_works: str
    fix_steps: list[str]
    after_fixing_check: str
    code_fix: str | None = None
    references: list[str] = Field(default_factory=list)

    @field_validator("in_one_sentence")
    @classmethod
    def validate_single_sentence(cls, value: str) -> str:
        text = " ".join((value or "").split()).strip()
        if not text:
            raise ValueError("in_one_sentence cannot be empty.")
        sentences = [s for s in _SENTENCE_BOUNDARY_RE.split(text) if s.strip()]
        if len(sentences) > 1:
            raise ValueError("in_one_sentence must be strictly one sentence.")
        if len(text.split()) > 35:
            raise ValueError("in_one_sentence must be concise (under 35 words).")
        return text

    @field_validator("fix_steps")
    @classmethod
    def validate_fix_steps(cls, steps: list[str]) -> list[str]:
        cleaned = [" ".join(s.split()).strip() for s in steps if s and s.strip()]
        if not cleaned:
            raise ValueError("fix_steps must contain at least 1 step.")
        if len(cleaned) > 4:
            raise ValueError("fix_steps must contain at most 4 steps.")
        for step in cleaned:
            if len(step.split()) > 25:
                raise ValueError("Each fix_steps item must be one short sentence (under 25 words).")
        return cleaned


class AIFixPatchContent(BaseModel):
    """Structured unified-diff fix-patch schema for infra_config checks."""

    diff: str
    framework_guess: str
    explanation_note: str

    @field_validator("diff")
    @classmethod
    def validate_unified_diff(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("Generated patch diff cannot be empty.")
        has_change_line = any(
            (line.startswith("+") and not line.startswith("+++"))
            or (line.startswith("-") and not line.startswith("---"))
            for line in text.splitlines()
        )
        if not has_change_line:
            raise ValueError("Generated patch must contain unified diff '+' or '-' change lines.")
        return value


class AIApplicationLogicFixContent(BaseModel):
    """Structured pseudocode fix schema for application_logic checks."""

    diff: str
    framework_guess: str
    explanation_note: str

    @field_validator("diff")
    @classmethod
    def validate_non_empty_code(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("Generated application-logic pseudocode cannot be empty.")
        return value


class AIProvider(Protocol):
    """Protocol implemented by swappable AI explanation providers."""

    provider_name: str
    model_name: str

    def complete_structured(
        self,
        system_prompt: str,
        user_content: str,
        schema: type[BaseModel],
    ) -> dict[str, Any]: ...


def _strip_json_fences(raw_text: str) -> str:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = _CODE_FENCE_RE.sub("", cleaned).strip()
    return cleaned


def _scrub_text_secrets(text: str | None) -> str | None:
    if text is None:
        return None
    scrubbed = _BEARER_IN_TEXT_RE.sub(
        lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "[REDACTED]",
        text,
    )
    return truncate_body(scrubbed, _AI_BODY_CHAR_LIMIT)


def _filter_relevant_headers(headers: dict[str, Any]) -> dict[str, Any]:
    redacted = redact_headers(headers or {})
    return {k: v for k, v in redacted.items() if str(k).lower() in _RELEVANT_HEADERS}


def sanitize_evidence_for_ai(evidence_list: list[Evidence]) -> list[dict[str, Any]]:
    """Ensure all evidence sent to any AI provider is strictly redacted and compact."""
    sanitized: list[dict[str, Any]] = []
    for ev in evidence_list[:_AI_MAX_EVIDENCE_ITEMS]:
        item: dict[str, Any] = {
            "method": ev.request_method,
            "url": redact_url(ev.request_url),
            "status": ev.response_status,
        }
        req_headers = _filter_relevant_headers(ev.request_headers or {})
        if req_headers:
            item["req_headers"] = req_headers
        req_body = _scrub_text_secrets(ev.request_body)
        if req_body:
            item["req_body"] = req_body
        resp_headers = _filter_relevant_headers(ev.response_headers or {})
        if resp_headers:
            item["resp_headers"] = resp_headers
        resp_body = _scrub_text_secrets(ev.response_body)
        if resp_body:
            item["resp_body"] = resp_body
        if ev.note:
            item["note"] = ev.note
        sanitized.append(item)
    return sanitized


def _compute_input_hash(payload: dict[str, Any], model_name: str) -> str:
    canonical = json.dumps(
        {"model": model_name, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_SECURITY_TERMINOLOGY_CONTEXT: dict[str, str] = {
    "bola": (
        "BOLA = Broken Object Level Authorization (OWASP API1:2023, CWE-639). "
        "An endpoint uses a client-supplied object ID/UUID without verifying that the "
        "authenticated caller owns or is authorized to access that specific object "
        "(related to IDOR — Insecure Direct Object Reference)."
    ),
    "bfla": (
        "BFLA = Broken Function Level Authorization (OWASP API5:2023, CWE-285). "
        "An API fails to enforce role/privilege checks on administrative or sensitive "
        "functions, allowing lower-privilege users to invoke restricted endpoints or methods."
    ),
    "rbac_matrix": (
        "BFLA / Broken Function Level Authorization (OWASP API5:2023, CWE-285). "
        "Inconsistent role-based access control allows a lower-privilege account to "
        "access privileged routes."
    ),
    "idor": (
        "IDOR = Insecure Direct Object Reference (BOLA / OWASP API1:2023). "
        "Changing a direct object identifier in the request grants unauthorized access "
        "to another user's record."
    ),
    "injection": (
        "SQL Injection / Injection (OWASP API8:2023, CWE-89). "
        "Untrusted input is interpolated into a backend database or command query "
        "without parameterization, allowing callers to alter query logic."
    ),
    "xss": (
        "Cross-Site Scripting (XSS, CWE-79). "
        "Untrusted input is reflected or stored and rendered in a browser context "
        "without proper output encoding, enabling arbitrary script execution."
    ),
    "ssrf": (
        "SSRF = Server-Side Request Forgery (OWASP API7:2023, CWE-918). "
        "A server fetches a remote URL supplied or influenced by an untrusted caller "
        "without validating the destination, exposing internal services or metadata."
    ),
    "jwt_checks": (
        "JWT Authentication Vulnerability / Broken Authentication (OWASP API2:2023). "
        "Weakness in JSON Web Token validation (e.g. accepting alg=none or skipping "
        "cryptographic signature verification)."
    ),
    "token_expiration": (
        "Broken Authentication / Token Expiration (OWASP API2:2023, CWE-613). "
        "Expired authentication tokens continue to be accepted by the server."
    ),
    "refresh_token_security": (
        "Broken Authentication / Refresh Token Reuse (OWASP API2:2023). "
        "Refresh tokens are not rotated or invalidated after use or logout."
    ),
    "auth_missing": (
        "Broken Authentication (OWASP API2:2023, CWE-306). "
        "A protected endpoint responds without requiring valid authentication."
    ),
    "session_authorization": (
        "Broken Authentication / Session Authorization (OWASP API2:2023, CWE-384). "
        "Session identifiers or role claims are not refreshed on login or privilege change."
    ),
    "cors": (
        "Security Misconfiguration / CORS (OWASP API8:2023, CWE-942). "
        "Cross-Origin Resource Sharing trusts arbitrary origins, potentially allowing "
        "untrusted sites to read authenticated API responses."
    ),
    "security_headers": (
        "Security Misconfiguration (OWASP API8:2023). "
        "Missing or weak HTTP security headers reduce browser-side defense-in-depth."
    ),
    "verbose_errors": (
        "Security Misconfiguration / Verbose Errors (OWASP API8:2023, CWE-209). "
        "Error responses expose internal stack traces, paths, or database details."
    ),
    "http_methods": (
        "Security Misconfiguration / Permissive HTTP Methods (OWASP API8:2023). "
        "Unexpected HTTP verbs are enabled on the endpoint."
    ),
    "mass_assignment": (
        "Broken Object Property Level Authorization / Mass Assignment (OWASP API3:2023, CWE-915). "
        "Request payload fields overwrite protected attributes such as roles or balances."
    ),
    "excessive_data_exposure": (
        "Broken Object Property Level Authorization / Excessive Data Exposure (OWASP API3:2023). "
        "Responses include sensitive or internal fields not filtered before serialization."
    ),
    "unrestricted_resource": (
        "Unrestricted Resource Consumption (OWASP API4:2023, CWE-400). "
        "Unbounded request body sizes or pagination limits risk memory/CPU exhaustion."
    ),
    "rate_limit": (
        "Unrestricted Resource Consumption / Missing Rate Limit (OWASP API4:2023, CWE-770). "
        "Endpoints lack throttling against automated brute-force or flooding."
    ),
    "shadow_endpoints": (
        "Improper Inventory Management (OWASP API9:2023). "
        "Undocumented, debug, or sensitive paths are exposed on the server."
    ),
}


def get_terminology_context(
    check_id: str | None,
    title: str | None,
    owasp_category: str | None,
) -> str:
    """Return trusted deterministic security terminology context for the finding."""
    base_id = (check_id or "").split(":", 1)[0].strip().lower()
    if base_id in _SECURITY_TERMINOLOGY_CONTEXT:
        return _SECURITY_TERMINOLOGY_CONTEXT[base_id]

    haystack = f"{check_id or ''} {title or ''} {owasp_category or ''}".lower()
    for key, desc in _SECURITY_TERMINOLOGY_CONTEXT.items():
        if key in haystack:
            return desc
    if "broken object level" in haystack:
        return _SECURITY_TERMINOLOGY_CONTEXT["bola"]
    if "broken function level" in haystack:
        return _SECURITY_TERMINOLOGY_CONTEXT["bfla"]
    if "sql" in haystack:
        return _SECURITY_TERMINOLOGY_CONTEXT["injection"]
    if "cross-site scripting" in haystack:
        return _SECURITY_TERMINOLOGY_CONTEXT["xss"]
    if "server-side request forgery" in haystack:
        return _SECURITY_TERMINOLOGY_CONTEXT["ssrf"]
    if "misconfiguration" in haystack:
        return _SECURITY_TERMINOLOGY_CONTEXT["security_headers"]
    return (
        f"Security finding ({owasp_category or 'API Security'}): rely strictly on the "
        "observed HTTP evidence and do not invent external definitions."
    )


def _compact_schema_hint(schema: type[BaseModel]) -> str:
    if schema is AIExplanationContent:
        return (
            '{"in_one_sentence":"one plain-language sentence (<=30 words)",'
            '"why_it_matters":"1-2 sentences business/real-world framing",'
            '"how_it_works":"2-3 sentences technical mechanism for junior devs",'
            '"fix_steps":["max 4 short one-sentence steps"],'
            '"after_fixing_check":"1 sentence on how to confirm the fix",'
            '"code_fix":"string or null","references":["string"]}'
        )
    if schema is AIApplicationLogicFixContent:
        return (
            '{"diff":"clean pseudocode string (no +/- diff markers, no nginx config)",'
            '"framework_guess":"string","explanation_note":"full paragraph string"}'
        )
    if schema is AIFixPatchContent:
        return (
            '{"diff":"unified diff string","framework_guess":"string",'
            '"explanation_note":"full paragraph string"}'
        )
    return json.dumps(schema.model_json_schema(), separators=(",", ":"))


class OllamaProvider:
    """Free local Ollama provider using the OpenAI-compatible chat completions endpoint."""

    provider_name = "ollama"

    def __init__(
        self,
        *,
        base_url: str | None = None,
        model: str | None = None,
        timeout_s: float = 120.0,
    ) -> None:
        resolved_base = (
            base_url or os.getenv("OLLAMA_BASE_URL") or settings.ollama_base_url
        ).rstrip("/")
        self.base_url = resolved_base
        self.model_name = (
            model or os.getenv("OLLAMA_EXPLAIN_MODEL") or settings.ollama_explain_model
        )
        self.timeout_s = timeout_s

    def _call_chat(self, messages: list[dict[str, str]], *, max_tokens: int = 512) -> str:
        endpoint = f"{self.base_url}/v1/chat/completions"
        req_body = {
            "model": self.model_name,
            "messages": messages,
            "temperature": 0.1,
            "max_tokens": max_tokens,
            "keep_alive": "10m",
            "response_format": {"type": "json_object"},
        }
        timeout_cfg = httpx.Timeout(connect=10.0, read=self.timeout_s, write=10.0, pool=10.0)

        def _post() -> httpx.Response:
            return httpx.post(endpoint, json=req_body, timeout=timeout_cfg)

        try:
            resp = _post()
        except httpx.TimeoutException as exc:
            logger.warning(
                "AI service timeout service=ollama model=%s url=%s timeout_s=%s",
                self.model_name,
                self.base_url,
                self.timeout_s,
            )
            raise AIProviderUnavailableError(
                f"Ollama model '{self.model_name}' timed out after {int(self.timeout_s)}s "
                "while generating (retry if the model was cold-loading)."
            ) from exc
        except httpx.ConnectError as exc:
            # Attempt one safe recovery if Ollama was stopped mid-session (outside pytest).
            if os.getenv("PYTEST_CURRENT_TEST") is None:
                readiness = ensure_ollama_running(
                    self.base_url,
                    required_models=[self.model_name],
                    auto_start=True,
                    wait_seconds=5.0,
                )
                if readiness.reachable:
                    try:
                        resp = _post()
                    except httpx.HTTPError:
                        resp = None  # type: ignore[assignment]
                else:
                    resp = None  # type: ignore[assignment]
            else:
                resp = None  # type: ignore[assignment]
            if resp is None:
                logger.warning(
                    "AI service unavailable service=ollama model=%s url=%s error_type=%s",
                    self.model_name,
                    self.base_url,
                    type(exc).__name__,
                )
                raise AIProviderUnavailableError(
                    "Local AI model not reachable — is Ollama running?"
                ) from exc
        except httpx.HTTPError as exc:
            logger.warning(
                "AI service unavailable service=ollama model=%s url=%s error_type=%s",
                self.model_name,
                self.base_url,
                type(exc).__name__,
            )
            raise AIProviderUnavailableError(
                "Local AI model not reachable — is Ollama running?"
            ) from exc

        if resp.status_code >= 400:
            body_lower = (resp.text or "").lower()
            if resp.status_code == 404 or ("model" in body_lower and "not found" in body_lower):
                raise AIProviderUnavailableError(
                    f"Ollama model '{self.model_name}' is not installed. "
                    f"Run: ollama pull {self.model_name}"
                )
            if resp.status_code == 503 or "loading" in body_lower:
                raise AIProviderUnavailableError(
                    f"Ollama is still loading model '{self.model_name}' into memory — "
                    "please retry in a moment."
                )
            if resp.status_code >= 500:
                raise AIProviderUnavailableError(
                    "Local AI model not reachable — is Ollama running?"
                )
            raise AIProviderUnavailableError(
                f"Local AI model returned HTTP {resp.status_code} — check Ollama model "
                f"'{self.model_name}'."
            )

        try:
            payload = resp.json()
            return str(payload["choices"][0]["message"]["content"])
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise AIInvalidOutputError("AI explanation unavailable (invalid model output)") from exc

    def complete_structured(
        self,
        system_prompt: str,
        user_content: str,
        schema: type[BaseModel],
    ) -> dict[str, Any]:
        schema_hint = _compact_schema_hint(schema)
        strict_system = (
            f"{system_prompt} "
            "Reply with ONLY a compact JSON object matching this shape (no markdown, no prose): "
            f"{schema_hint}"
        )
        messages: list[dict[str, str]] = [
            {"role": "system", "content": strict_system},
            {"role": "user", "content": user_content},
        ]
        max_tokens = 600 if schema in (AIFixPatchContent, AIApplicationLogicFixContent) else 550

        last_raw = ""
        for attempt in range(2):
            last_raw = self._call_chat(messages, max_tokens=max_tokens)
            try:
                parsed = json.loads(_strip_json_fences(last_raw))
                validated = schema.model_validate(parsed)
                return validated.model_dump()
            except (ValueError, ValidationError) as exc:
                if attempt == 0:
                    messages.append({"role": "assistant", "content": last_raw})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"Your last response failed validation ({exc}). Return ONLY valid "
                                "JSON matching the schema and length rules, with no extra text."
                            ),
                        }
                    )
                    continue
                raise AIInvalidOutputError(
                    "AI explanation unavailable (invalid model output)"
                ) from None

        raise AIInvalidOutputError("AI explanation unavailable (invalid model output)")


class AnthropicProvider:
    """Optional paid Anthropic provider using tool-use structured output."""

    provider_name = "anthropic"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        client: Any | None = None,
    ) -> None:
        resolved_key = (
            api_key if api_key is not None else os.getenv("ANTHROPIC_API_KEY", "")
        ) or settings.anthropic_api_key
        if not resolved_key and client is None:
            raise AIProviderConfigError(
                "ANTHROPIC_API_KEY is not set. Set ANTHROPIC_API_KEY or use AI_PROVIDER=ollama."
            )
        self.api_key = resolved_key
        self.model_name = model or settings.anthropic_explain_model
        self._client = client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import anthropic  # type: ignore[import-not-found]
        except ImportError as exc:
            raise AIProviderConfigError(
                "The 'anthropic' package is not installed. Install it or use AI_PROVIDER=ollama."
            ) from exc
        return anthropic.Anthropic(api_key=self.api_key)

    def complete_structured(
        self,
        system_prompt: str,
        user_content: str,
        schema: type[BaseModel],
    ) -> dict[str, Any]:
        client = self._get_client()
        tool_name = "provide_explanation"
        try:
            response = client.messages.create(
                model=self.model_name,
                max_tokens=1024,
                system=system_prompt,
                messages=[{"role": "user", "content": user_content}],
                tools=[
                    {
                        "name": tool_name,
                        "description": "Return a structured security finding explanation.",
                        "input_schema": schema.model_json_schema(),
                    }
                ],
                tool_choice={"type": "tool", "name": tool_name},
            )
        except Exception as exc:
            raise AIProviderUnavailableError(f"Anthropic API request failed: {exc}") from exc

        for block in getattr(response, "content", []) or []:
            if (
                getattr(block, "type", None) == "tool_use"
                and getattr(block, "name", None) == tool_name
            ):
                try:
                    validated = schema.model_validate(getattr(block, "input", {}))
                    return validated.model_dump()
                except ValidationError as exc:
                    raise AIInvalidOutputError(
                        "AI explanation unavailable (invalid model output)"
                    ) from exc

        raise AIInvalidOutputError("AI explanation unavailable (invalid model output)")


def get_ai_provider(*, task: str = "explain") -> AIProvider:
    """Select the configured AI provider from ``AI_PROVIDER`` (defaults to ``ollama``)."""
    selected = (os.getenv("AI_PROVIDER") or settings.ai_provider or "ollama").strip().lower()
    if selected == "ollama":
        if task == "fix":
            fix_model = (
                os.getenv("OLLAMA_FIX_MODEL")
                or settings.ollama_fix_model
                or os.getenv("OLLAMA_EXPLAIN_MODEL")
                or settings.ollama_explain_model
            )
            fix_timeout = float(os.getenv("OLLAMA_FIX_TIMEOUT_S") or settings.ollama_fix_timeout_s)
            return OllamaProvider(model=fix_model, timeout_s=fix_timeout)
        explain_timeout = float(
            os.getenv("OLLAMA_EXPLAIN_TIMEOUT_S") or settings.ollama_explain_timeout_s
        )
        return OllamaProvider(timeout_s=explain_timeout)
    if selected == "anthropic":
        if task == "fix":
            fix_model = os.getenv("ANTHROPIC_FIX_MODEL") or settings.anthropic_fix_model
            return AnthropicProvider(model=fix_model)
        return AnthropicProvider()
    raise AIProviderConfigError(
        f"Unsupported AI_PROVIDER '{selected}'. Use 'ollama' or 'anthropic'."
    )


def explain_finding(
    db: Session,
    finding: Finding,
    *,
    provider: AIProvider | None = None,
) -> dict[str, Any]:
    """Return a cached or newly generated structured explanation for ``finding``."""
    if finding.confidence == Confidence.LOW or str(finding.confidence) == "low":
        return {
            "status": "skipped_low_confidence",
            "cached": False,
            "provider": None,
            "model": None,
            "explanation": None,
            "message": LOW_CONFIDENCE_MESSAGE,
            "helpful": finding.ai_explanation_helpful,
        }

    redacted_evidence = sanitize_evidence_for_ai(list(finding.evidence or []))
    terminology_context = get_terminology_context(
        finding.check_id,
        finding.title,
        finding.owasp_category,
    )
    confidence_val = (
        finding.confidence.value
        if hasattr(finding.confidence, "value")
        else str(finding.confidence)
    )
    user_payload = {
        "schema_version": 3,
        "check_id": finding.check_id,
        "title": finding.title,
        "severity": str(
            finding.severity.value if hasattr(finding.severity, "value") else finding.severity
        ),
        "confidence": confidence_val,
        "owasp_category": finding.owasp_category,
        "cwe": finding.cwe,
        "terminology_context": terminology_context,
        "description": truncate_body(finding.description or "", 512),
        "evidence": redacted_evidence,
    }

    active_provider = provider or get_ai_provider()
    input_hash = _compute_input_hash(user_payload, active_provider.model_name)

    with _single_flight(f"explain:{finding.id}:{input_hash}"):
        db.refresh(finding)
        if (
            isinstance(finding.ai_explanation, dict)
            and "explanation" in finding.ai_explanation
            and finding.ai_explanation.get("input_hash") == input_hash
        ):
            cached_payload = dict(finding.ai_explanation)
            cached_payload["cached"] = True
            cached_payload["helpful"] = finding.ai_explanation_helpful
            return cached_payload

        system_prompt = (
            "You are a senior AppSec engineer explaining an API security finding accurately so "
            "both a non-technical reader and a junior developer understand it in under 30 seconds. "
            f"TRUSTED TERMINOLOGY CONTEXT: {terminology_context} "
            "STRICT ACCURACY RULES: "
            "(A) Identify the vulnerability using the exact terminology above — NEVER invent or "
            "redefine acronyms. "
            "(B) Base your explanation strictly on the provided finding fields and redacted HTTP "
            "evidence; explain why the evidence supports the finding (e.g. which profile accessed "
            "whose resource). "
            "(C) NEVER invent technologies, frameworks, endpoints, or evidence not present in the "
            "input. If evidence is insufficient, state that uncertainty plainly. "
            "(D) Distinguish confirmed findings (high/medium confidence) from potential ones. "
            "Return these short fields: "
            "(1) in_one_sentence: strictly ONE plain-language sentence (<=30 words), "
            "(2) why_it_matters: 1-2 sentences of realistic business/security impact, "
            "(3) how_it_works: 2-3 sentences explaining root cause and evidence for a junior dev, "
            "(4) fix_steps: max 4 short one-sentence steps (<=20 words each, last is re-testing), "
            "(5) after_fixing_check: 1 sentence on how to confirm the fix worked, "
            "(6) code_fix: optional short snippet, (7) references: relevant OWASP/CWE links."
        )
        user_content = json.dumps(user_payload, ensure_ascii=False, separators=(",", ":"))

        explanation_dict = active_provider.complete_structured(
            system_prompt,
            user_content,
            AIExplanationContent,
        )

        stored = {
            "status": "ok",
            "provider": active_provider.provider_name,
            "model": active_provider.model_name,
            "input_hash": input_hash,
            "explanation": explanation_dict,
            "message": None,
        }
        finding.ai_explanation = stored
        db.commit()
        db.refresh(finding)

        return {
            **stored,
            "cached": False,
            "helpful": finding.ai_explanation_helpful,
        }


_PROXY_SERVERS = ("openresty", "nginx", "cloudflare", "envoy", "haproxy", "varnish", "traefik")


def infer_framework(target: Target | None, evidence_list: list[Evidence]) -> str:
    """Infer backend framework from target.tech_stack or clear app-level headers.

    Never presents a reverse-proxy/gateway Server header (e.g. openresty, nginx)
    as the backend application framework.
    """
    if target is not None and target.tech_stack and target.tech_stack.strip():
        return target.tech_stack.strip()

    headers_blob = " ".join(
        f"{k}:{v}"
        for ev in evidence_list
        for k, v in (ev.response_headers or {}).items()
        if str(k).lower() in {"server", "x-powered-by"}
    ).lower()

    if "express" in headers_blob:
        return "Express (Node.js)"
    if "werkzeug" in headers_blob or "flask" in headers_blob:
        return "Flask (Python)"
    if "uvicorn" in headers_blob or "starlette" in headers_blob or "fastapi" in headers_blob:
        return "FastAPI (Python)"
    if "django" in headers_blob or "wsgiserver" in headers_blob:
        return "Django (Python)"
    if "kestrel" in headers_blob or "asp.net" in headers_blob:
        return "ASP.NET Core"

    for proxy in _PROXY_SERVERS:
        if proxy in headers_blob:
            return f"Not confidently determined (proxy/gateway detected: {proxy})"

    return "Not confidently determined"


def generate_fix_patch(
    db: Session,
    finding: Finding,
    *,
    target: Target | None = None,
    provider: AIProvider | None = None,
    on_stage: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Generate (or return cached) category-aware fix proposal and self-verify when applicable."""
    if finding.confidence == Confidence.LOW or str(finding.confidence) == "low":
        return {
            "status": "skipped_low_confidence",
            "cached": False,
            "provider": None,
            "model": None,
            "diff": None,
            "framework_guess": None,
            "explanation_note": None,
            "fix_category": None,
            "patch_label": None,
            "verification": None,
            "message": LOW_CONFIDENCE_MESSAGE,
        }

    evidence_list = list(finding.evidence or [])
    redacted_evidence = sanitize_evidence_for_ai(evidence_list)
    framework_hint = infer_framework(target, evidence_list)
    fix_category = classify_fix_category(finding.check_id)
    user_payload = {
        "check_id": finding.check_id,
        "fix_category": fix_category,
        "title": finding.title,
        "severity": str(
            finding.severity.value if hasattr(finding.severity, "value") else finding.severity
        ),
        "owasp_category": finding.owasp_category,
        "description": truncate_body(finding.description or "", 512),
        "framework_hint": framework_hint,
        "evidence": redacted_evidence,
    }

    active_provider = provider or get_ai_provider(task="fix")
    input_hash = _compute_input_hash(user_payload, active_provider.model_name)

    with _single_flight(f"fix:{finding.id}:{input_hash}"):
        db.refresh(finding)
        if (
            isinstance(finding.ai_fix_patch, dict)
            and "diff" in finding.ai_fix_patch
            and finding.ai_fix_patch.get("input_hash") == input_hash
        ):
            cached_payload = dict(finding.ai_fix_patch)
            cached_payload["cached"] = True
            return cached_payload

        if fix_category == "application_logic":
            schema_cls: type[BaseModel] = AIApplicationLogicFixContent
            patch_label = "Illustrative application logic — not a verified source patch"
            system_prompt = (
                "You are a senior AppSec engineer writing ILLUSTRATIVE APPLICATION-LOGIC "
                "PSEUDOCODE for a confirmed API vulnerability. "
                "HARD CONSTRAINT: This vulnerability is an application-logic/authorization flaw, "
                "NOT an infrastructure issue. Produce ONLY pseudocode-level application logic "
                "(e.g. Python-style pseudocode showing the ownership, role, or validation check "
                "that must exist in the API handler/service). Do NOT output unified diff +/- "
                "markers, and NEVER generate nginx, OpenResty, Apache, Envoy, or reverse-proxy/"
                "gateway configuration (such as proxy_set_header or add_header) as the fix. "
                "In explanation_note, write: first ONE plain-language sentence (e.g. 'This adds "
                "a check that only lets you see your own data.'), followed by up to 2 sentences "
                "stating plainly that this requires a source-code change in the API's own "
                "authorization logic (not infrastructure config) and where in a typical codebase "
                f"it belongs. Backend framework info: {framework_hint}."
            )
        else:
            schema_cls = AIFixPatchContent
            patch_label = "Infrastructure / gateway configuration diff"
            system_prompt = (
                "You are a senior AppSec engineer writing a minimal unified diff (.patch) for a "
                "confirmed API infrastructure/header/CORS/rate-limit misconfiguration. "
                "In explanation_note, write: first ONE plain-language sentence explaining what "
                "the change does, followed by up to 2 sentences of technical detail on where in "
                "a typical codebase or gateway configuration this fix belongs. "
                f"Target framework/gateway context: {framework_hint}."
            )

        user_content = json.dumps(user_payload, ensure_ascii=False, separators=(",", ":"))

        if on_stage is not None:
            on_stage(
                "Generating illustrative application-logic fix with AI..."
                if fix_category == "application_logic"
                else "Generating minimal diff patch with AI..."
            )

        try:
            patch_dict = active_provider.complete_structured(
                system_prompt,
                user_content,
                schema_cls,
            )
        except AIInvalidOutputError as exc:
            raise AIInvalidOutputError(
                "AI fix generation unavailable (invalid model output)"
            ) from exc

        if on_stage is not None:
            on_stage("Verifying patch against isolated in-memory mock...")

        verification = verify_fix_patch(finding.check_id, patch_dict)
        stored = {
            "status": "ok",
            "provider": active_provider.provider_name,
            "model": active_provider.model_name,
            "input_hash": input_hash,
            "diff": patch_dict["diff"],
            "framework_guess": patch_dict["framework_guess"],
            "explanation_note": patch_dict["explanation_note"],
            "fix_category": fix_category,
            "patch_label": patch_label,
            "verification": {
                "status": verification.status,
                "check_id": verification.check_id,
                "detail": verification.detail,
            },
            "message": None,
        }
        finding.ai_fix_patch = stored
        db.commit()
        db.refresh(finding)

        return {
            **stored,
            "cached": False,
        }

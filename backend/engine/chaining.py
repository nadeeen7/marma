"""Rule-based attack chain correlator over stored findings and evidence.

This module performs a purely read-only, heuristic correlation pass over the
findings and evidence of a single scan. It never issues HTTP requests.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.db.models import CheckResult, Endpoint, Evidence, Finding, FindingStatus, Severity

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
    }
)
_REDACTED = "[REDACTED]"
_PATH_PREFIX_SKIP = frozenset({"api", "v1", "v2", "v3", "rest"})


@dataclass(frozen=True, slots=True)
class ChainRule:
    """Declarative metadata for a heuristic attack-chain link rule."""

    id: str
    reason: str
    description: str


CHAIN_RULES: dict[str, ChainRule] = {
    "exposed_surface_to_bola": ChainRule(
        id="exposed_surface_to_bola",
        reason="exposed endpoint enables IDOR/BOLA",
        description=(
            "An unauthenticated or undocumented endpoint exposes object references or routes "
            "that enable Broken Object Level Authorization on the same or related resource."
        ),
    ),
    "bola_to_privilege_escalation": ChainRule(
        id="bola_to_privilege_escalation",
        reason="object access enables privilege escalation",
        description=(
            "A BOLA finding on a resource links to a Mass Assignment or BFLA finding "
            "targeting the same or related resource."
        ),
    ),
    "forged_jwt_reused": ChainRule(
        id="forged_jwt_reused",
        reason="forged token reused",
        description=(
            "A weak/forged JWT (alg=none or unverified signature) observed in evidence "
            "is accepted on another finding's request."
        ),
    ),
    "leaked_credential_reused": ChainRule(
        id="leaked_credential_reused",
        reason="leaked credential reused",
        description=(
            "A credential or token leaked in an excessive data exposure response "
            "appears in a subsequent finding's request evidence."
        ),
    ),
}


@dataclass(slots=True)
class AttackChainNode:
    id: str
    finding_id: UUID
    check_id: str
    title: str
    severity: Severity
    status: FindingStatus
    method: str | None = None
    path: str | None = None
    owasp_category: str | None = None


@dataclass(slots=True)
class AttackChainEdge:
    id: str
    source: str
    target: str
    rule_id: str
    reason: str


@dataclass(slots=True)
class AttackChainGraph:
    nodes: list[AttackChainNode] = field(default_factory=list)
    edges: list[AttackChainEdge] = field(default_factory=list)


def _extract_resource_group(path: str | None) -> str | None:
    if not path:
        return None
    parts = [p.lower() for p in path.split("?", 1)[0].split("/") if p]
    for part in parts:
        if part in _PATH_PREFIX_SKIP or (part.startswith("{") and part.endswith("}")):
            continue
        return part
    return parts[0] if parts else None


def _extract_finding_path(
    finding: Finding,
    check_result_endpoint: dict[UUID, UUID | None],
    endpoint_map: dict[UUID, Endpoint],
) -> str | None:
    ep_id = check_result_endpoint.get(finding.check_result_id) if finding.check_result_id else None
    if ep_id and ep_id in endpoint_map:
        return endpoint_map[ep_id].path
    for ev in finding.evidence:
        if ev.request_url:
            parts = ev.request_url.split("://", 1)
            tail = parts[1] if len(parts) == 2 else parts[0]
            slash_idx = tail.find("/")
            if slash_idx != -1:
                return tail[slash_idx:].split("?", 1)[0]
    match = re.search(r"(/[A-Za-z0-9_.\-{}/]+)", f"{finding.title} {finding.description}")
    return match.group(1) if match else None


def _extract_finding_method(
    finding: Finding,
    check_result_endpoint: dict[UUID, UUID | None],
    endpoint_map: dict[UUID, Endpoint],
) -> str | None:
    ep_id = check_result_endpoint.get(finding.check_result_id) if finding.check_result_id else None
    if ep_id and ep_id in endpoint_map:
        return endpoint_map[ep_id].method
    for ev in finding.evidence:
        if ev.request_method:
            return ev.request_method
    return None


def _extract_jwts_from_evidence(evidence_list: list[Evidence]) -> set[str]:
    tokens: set[str] = set()
    for ev in evidence_list:
        blobs: list[str] = []
        if ev.request_body:
            blobs.append(ev.request_body)
        if ev.response_body:
            blobs.append(ev.response_body)
        if isinstance(ev.request_headers, dict):
            blobs.extend(str(v) for v in ev.request_headers.values())
        for blob in blobs:
            for match in _JWT_RE.finditer(blob):
                tokens.add(match.group(0))
    return tokens


def _extract_leaked_secrets(evidence_list: list[Evidence]) -> set[str]:
    leaked: set[str] = set()

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).lower() in _SECRET_KEYS and isinstance(v, str):
                    val = v.strip()
                    if val and val != _REDACTED and len(val) >= 4:
                        leaked.add(val)
                else:
                    _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    for ev in evidence_list:
        if not ev.response_body:
            continue
        try:
            parsed = json.loads(ev.response_body)
        except ValueError:
            continue
        _walk(parsed)
    return leaked


def _request_contains_any(evidence_list: list[Evidence], candidates: set[str]) -> bool:
    if not candidates:
        return False
    for ev in evidence_list:
        haystacks: list[str] = []
        if ev.request_body:
            haystacks.append(ev.request_body)
        if ev.request_url:
            haystacks.append(ev.request_url)
        if isinstance(ev.request_headers, dict):
            haystacks.extend(str(v) for v in ev.request_headers.values())
        joined = "\n".join(haystacks)
        if any(cand in joined for cand in candidates):
            return True
    return False


def build_attack_chains(db: Session, scan_id: UUID) -> AttackChainGraph:
    """Correlate stored findings and evidence for ``scan_id`` into an attack chain graph."""
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.scan_id == scan_id)
            .options(selectinload(Finding.evidence))
            .order_by(Finding.created_at.asc())
        ).all()
    )
    if len(findings) < 2:
        return AttackChainGraph()

    cr_ids = {f.check_result_id for f in findings if f.check_result_id is not None}
    check_result_endpoint: dict[UUID, UUID | None] = {}
    if cr_ids:
        for cr in db.scalars(select(CheckResult).where(CheckResult.id.in_(cr_ids))).all():
            check_result_endpoint[cr.id] = cr.endpoint_id

    ep_ids = {eid for eid in check_result_endpoint.values() if eid is not None}
    endpoint_map: dict[UUID, Endpoint] = {}
    if ep_ids:
        for ep in db.scalars(select(Endpoint).where(Endpoint.id.in_(ep_ids))).all():
            endpoint_map[ep.id] = ep

    paths: dict[UUID, str | None] = {
        f.id: _extract_finding_path(f, check_result_endpoint, endpoint_map) for f in findings
    }
    methods: dict[UUID, str | None] = {
        f.id: _extract_finding_method(f, check_result_endpoint, endpoint_map) for f in findings
    }
    groups: dict[UUID, str | None] = {f.id: _extract_resource_group(paths[f.id]) for f in findings}

    edges: list[AttackChainEdge] = []
    seen_edges: set[tuple[UUID, UUID, str]] = set()

    def _add_edge(src: Finding, dst: Finding, rule_id: str) -> None:
        if src.id == dst.id:
            return
        key = (src.id, dst.id, rule_id)
        if key in seen_edges:
            return
        seen_edges.add(key)
        rule = CHAIN_RULES[rule_id]
        edges.append(
            AttackChainEdge(
                id=f"{src.id}->{dst.id}:{rule_id}",
                source=str(src.id),
                target=str(dst.id),
                rule_id=rule.id,
                reason=rule.reason,
            )
        )

    # Rule 1: shadow_endpoints / auth_missing -> bola on same or related resource group.
    for src in findings:
        if not (src.check_id.startswith("shadow_endpoints") or src.check_id == "auth_missing"):
            continue
        src_group = groups[src.id]
        for dst in findings:
            if dst.check_id != "bola":
                continue
            dst_group = groups[dst.id]
            if src_group and dst_group and src_group == dst_group:
                _add_edge(src, dst, "exposed_surface_to_bola")

    # Rule 2: bola -> mass_assignment / bfla on same or related resource group.
    for src in findings:
        if src.check_id != "bola":
            continue
        src_group = groups[src.id]
        for dst in findings:
            if dst.check_id not in {"mass_assignment", "bfla"}:
                continue
            dst_group = groups[dst.id]
            if src_group and dst_group and src_group == dst_group:
                _add_edge(src, dst, "bola_to_privilege_escalation")

    # Rule 3: jwt_checks (alg_none / signature_not_verified) -> other finding reusing forged token.
    for src in findings:
        if src.check_id not in {"jwt_checks:alg_none", "jwt_checks:signature_not_verified"}:
            continue
        forged_tokens = _extract_jwts_from_evidence(list(src.evidence))
        if not forged_tokens:
            continue
        for dst in findings:
            if dst.id == src.id:
                continue
            if _request_contains_any(list(dst.evidence), forged_tokens):
                _add_edge(src, dst, "forged_jwt_reused")

    # Rule 4: excessive_data_exposure leaking secret -> later finding reusing that leaked value.
    for src in findings:
        if not src.check_id.startswith("excessive_data_exposure"):
            continue
        leaked = _extract_leaked_secrets(list(src.evidence))
        if not leaked:
            continue
        for dst in findings:
            if dst.id == src.id:
                continue
            if _request_contains_any(list(dst.evidence), leaked):
                _add_edge(src, dst, "leaked_credential_reused")

    if not edges:
        return AttackChainGraph()

    connected_ids = {e.source for e in edges} | {e.target for e in edges}
    nodes = [
        AttackChainNode(
            id=str(f.id),
            finding_id=f.id,
            check_id=f.check_id,
            title=f.title,
            severity=f.severity,
            status=f.status,
            method=methods[f.id],
            path=paths[f.id],
            owasp_category=f.owasp_category,
        )
        for f in findings
        if str(f.id) in connected_ids
    ]
    return AttackChainGraph(nodes=nodes, edges=edges)

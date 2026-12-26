from __future__ import annotations

import base64
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit
from uuid import UUID

import httpx

from app.db.models import AuthType
from engine.base import EvidenceData
from engine.context import DecryptedAuthProfile

REDACTED = "[REDACTED]"
DEFAULT_MAX_RPS = 5.0
DEFAULT_TIMEOUT_S = 10.0
DEFAULT_RETRIES = 1
DEFAULT_MAX_BODY_BYTES = 64 * 1024  # 64 KB
DEFAULT_MAX_REDIRECTS = 5
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "cookie",
        "set-cookie",
    }
)

SENSITIVE_QUERY_PARAMS = frozenset(
    {
        "api_key",
        "apikey",
        "token",
        "access_token",
        "auth",
        "key",
        "secret",
        "password",
        "sig",
        "signature",
    }
)


class ScopeViolationError(RuntimeError):
    """Raised when a request or redirect targets a host outside allowed_hosts."""


class RequestCapExceededError(RuntimeError):
    """Raised when a scan exceeds its configured maximum request count."""


@dataclass(slots=True)
class HttpExchange:
    """Redacted, truncated record of a single HTTP exchange."""

    request_method: str
    request_url: str
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None
    response_status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str | None = None
    response_time_ms: int | None = None
    auth_profile_id: UUID | None = None
    error: str | None = None

    def to_evidence(self, note: str | None = None) -> EvidenceData:
        return EvidenceData(
            request_method=self.request_method,
            request_url=self.request_url,
            request_headers=dict(self.request_headers),
            request_body=self.request_body,
            response_status=self.response_status,
            response_headers=dict(self.response_headers),
            response_body=self.response_body,
            response_time_ms=self.response_time_ms,
            note=note,
        )


def _normalize_host(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned


def _parse_allowed_host(entry: str) -> tuple[str, int | None]:
    raw = entry.strip()
    if "://" in raw:
        parsed = urlsplit(raw)
        if parsed.hostname:
            return _normalize_host(parsed.hostname), parsed.port
    # Handle bare IPv6 with optional port like [::1]:8000
    if raw.startswith("["):
        end = raw.find("]")
        if end != -1:
            host = _normalize_host(raw[: end + 1])
            rest = raw[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, None
    if raw.count(":") == 1:
        host_part, port_part = raw.rsplit(":", 1)
        if port_part.isdigit():
            return _normalize_host(host_part), int(port_part)
    return _normalize_host(raw), None


def is_url_in_scope(url: str, allowed_hosts: list[str]) -> bool:
    """Return True if ``url`` uses http/https and matches an entry in ``allowed_hosts``."""
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    if not parsed.hostname:
        return False

    req_host = _normalize_host(parsed.hostname)
    req_port = parsed.port

    for entry in allowed_hosts:
        if not entry or not entry.strip():
            continue
        allowed_host, allowed_port = _parse_allowed_host(entry)
        if req_host != allowed_host:
            continue
        if allowed_port is None or req_port == allowed_port:
            return True
    return False


def truncate_body(body: str | None, max_body_bytes: int = DEFAULT_MAX_BODY_BYTES) -> str | None:
    """Truncate body text so its UTF-8 encoding does not exceed ``max_body_bytes``."""
    if body is None:
        return None
    encoded = body.encode("utf-8", errors="replace")
    if len(encoded) <= max_body_bytes:
        return body
    truncated = encoded[:max_body_bytes].decode("utf-8", errors="ignore")
    return f"{truncated}\n... [TRUNCATED]"


def scrub_secrets(text: str | None, secret_values: set[str]) -> str | None:
    """Replace any known secret values in ``text`` with ``[REDACTED]``."""
    if text is None or not secret_values:
        return text
    result = text
    for secret in sorted(secret_values, key=len, reverse=True):
        if secret and secret in result:
            result = result.replace(secret, REDACTED)
    return result


def redact_url(
    url: str,
    *,
    extra_sensitive_params: set[str] | None = None,
    secret_values: set[str] | None = None,
) -> str:
    """Redact sensitive query parameters and literal secret values from a URL."""
    sensitive_params = set(SENSITIVE_QUERY_PARAMS)
    if extra_sensitive_params:
        sensitive_params.update(p.lower() for p in extra_sensitive_params)

    parsed = urlsplit(url)
    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if k.lower() in sensitive_params:
                redacted_pairs.append((k, REDACTED))
            else:
                redacted_val = scrub_secrets(v, secret_values or set())
                redacted_pairs.append((k, redacted_val if redacted_val is not None else v))
        query = urlencode(redacted_pairs, doseq=True)

    rebuilt = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, parsed.fragment))
    redacted = scrub_secrets(rebuilt, secret_values or set())
    return redacted if redacted is not None else rebuilt


def redact_headers(
    headers: Mapping[str, str],
    *,
    extra_sensitive_headers: set[str] | None = None,
    secret_values: set[str] | None = None,
) -> dict[str, str]:
    """Redact sensitive headers and literal secret values."""
    sensitive = set(SENSITIVE_HEADERS)
    if extra_sensitive_headers:
        sensitive.update(h.lower() for h in extra_sensitive_headers)

    output: dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() in sensitive:
            output[key] = REDACTED
        else:
            scrubbed = scrub_secrets(str(value), secret_values or set())
            output[key] = scrubbed if scrubbed is not None else ""
    return output


def _collect_secret_variants(profiles: list[DecryptedAuthProfile]) -> set[str]:
    variants: set[str] = set()
    for profile in profiles:
        secret = profile.secret
        if not secret:
            continue
        if len(secret) >= 4:
            variants.add(secret)
            encoded = quote(secret, safe="")
            if encoded != secret:
                variants.add(encoded)
        if profile.type == AuthType.BASIC:
            if ":" in secret:
                b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
                variants.add(b64)
            elif profile.extra.get("username"):
                raw = f"{profile.extra['username']}:{secret}"
                b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
                variants.add(b64)
    return variants


def _serialize_request_body(
    content: bytes | str | None,
    json_body: Any | None,
    data: Mapping[str, Any] | None,
) -> str | None:
    if content is not None:
        if isinstance(content, bytes):
            return content.decode("utf-8", errors="replace")
        return content
    if json_body is not None:
        import json

        return json.dumps(json_body, ensure_ascii=False, default=str)
    if data is not None:
        return urlencode(list(data.items()), doseq=True)
    return None


def _apply_auth_profile(
    profile: DecryptedAuthProfile | None,
    url: str,
    headers: dict[str, str],
) -> tuple[str, dict[str, str]]:
    if profile is None or profile.type == AuthType.NONE:
        return url, headers

    secret = profile.secret or ""
    if not secret:
        return url, headers

    auth_type = profile.type
    if auth_type in {AuthType.BEARER, AuthType.JWT}:
        header_name = profile.header_name or "Authorization"
        headers[header_name] = f"Bearer {secret}"
        return url, headers

    if auth_type == AuthType.API_KEY:
        location = str(profile.extra.get("in") or profile.extra.get("location") or "header").lower()
        name = profile.header_name or str(profile.extra.get("param_name") or "X-API-Key")
        if location == "query":
            param_name = profile.header_name or str(profile.extra.get("param_name") or "api_key")
            parsed = urlsplit(url)
            pairs = parse_qsl(parsed.query, keep_blank_values=True)
            pairs.append((param_name, secret))
            new_query = urlencode(pairs, doseq=True)
            return urlunsplit(
                (parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment)
            ), headers
        prefix = profile.extra.get("prefix")
        headers[name] = f"{prefix} {secret}".strip() if prefix else secret
        return url, headers

    if auth_type == AuthType.BASIC:
        if ":" in secret:
            encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        elif profile.extra.get("username"):
            raw = f"{profile.extra['username']}:{secret}"
            encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        else:
            encoded = secret
        headers[profile.header_name or "Authorization"] = f"Basic {encoded}"
        return url, headers

    if auth_type == AuthType.CUSTOM_HEADER:
        if not profile.header_name:
            raise ValueError(
                f"Auth profile '{profile.label}' has type 'custom_header' without header_name."
            )
        headers[profile.header_name] = secret
        return url, headers

    return url, headers


class LoggedHttpClient:
    """Scope-locked, rate-limited, secret-redacting HTTP client wrapper over httpx."""

    def __init__(
        self,
        allowed_hosts: list[str],
        *,
        auth_profiles: list[DecryptedAuthProfile] | None = None,
        max_rps: float = DEFAULT_MAX_RPS,
        delay_ms: int = 0,
        timeout: float = DEFAULT_TIMEOUT_S,
        retries: int = DEFAULT_RETRIES,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        max_requests: int | None = None,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        on_exchange: Callable[[HttpExchange], None] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.allowed_hosts = list(allowed_hosts)
        self.auth_profiles = list(auth_profiles or [])
        self.max_rps = max_rps
        self.delay_ms = max(0, int(delay_ms))
        self.timeout = timeout
        self.retries = max(0, int(retries))
        self.max_body_bytes = max_body_bytes
        self.max_requests = max_requests
        self.max_redirects = max_redirects
        self._on_exchange = on_exchange

        self._min_interval_s = 0.0
        if self.max_rps and self.max_rps > 0:
            self._min_interval_s = 1.0 / float(self.max_rps)
        if self.delay_ms > 0:
            self._min_interval_s = max(self._min_interval_s, self.delay_ms / 1000.0)

        self._rate_lock = threading.Lock()
        self._next_allowed_time = 0.0
        self._request_count = 0

        self._extra_sensitive_headers: set[str] = set()
        self._extra_sensitive_params: set[str] = set()
        for profile in self.auth_profiles:
            location = str(
                profile.extra.get("in") or profile.extra.get("location") or "header"
            ).lower()
            if profile.type == AuthType.API_KEY and location == "query":
                param_name = profile.header_name or str(
                    profile.extra.get("param_name") or "api_key"
                )
                self._extra_sensitive_params.add(param_name.lower())
            elif profile.header_name:
                self._extra_sensitive_headers.add(profile.header_name.lower())
        self._secret_values = _collect_secret_variants(self.auth_profiles)

        self.exchanges: list[HttpExchange] = []
        self.last_exchange: HttpExchange | None = None
        self._client = httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(self.timeout),
            transport=transport,
        )

    @property
    def request_count(self) -> int:
        return self._request_count

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> LoggedHttpClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _record_exchange(self, exchange: HttpExchange) -> HttpExchange:
        self.exchanges.append(exchange)
        self.last_exchange = exchange
        if self._on_exchange is not None:
            self._on_exchange(exchange)
        return exchange

    def _acquire_slot(self) -> None:
        with self._rate_lock:
            if self.max_requests is not None and self._request_count >= self.max_requests:
                raise RequestCapExceededError(
                    f"Global request cap reached ({self.max_requests} requests)."
                )
            if self._min_interval_s > 0:
                now = time.monotonic()
                wait_s = self._next_allowed_time - now
                if wait_s > 0:
                    time.sleep(wait_s)
                    now = time.monotonic()
                self._next_allowed_time = now + self._min_interval_s
            self._request_count += 1

    def _build_redacted_url(self, url: str) -> str:
        return redact_url(
            url,
            extra_sensitive_params=self._extra_sensitive_params,
            secret_values=self._secret_values,
        )

    def _build_redacted_headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        return redact_headers(
            headers,
            extra_sensitive_headers=self._extra_sensitive_headers,
            secret_values=self._secret_values,
        )

    def _build_body(self, body: str | None) -> str | None:
        if body is None:
            return None
        scrubbed = scrub_secrets(body, self._secret_values)
        return truncate_body(scrubbed, self.max_body_bytes)

    def _ensure_in_scope(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        req_body: str | None,
        auth_profile_id: UUID | None,
        *,
        is_redirect: bool = False,
    ) -> None:
        if is_url_in_scope(url, self.allowed_hosts):
            return
        safe_url = self._build_redacted_url(url)
        kind = "redirect" if is_redirect else "request"
        error_msg = f"Blocked off-scope {kind} to {safe_url}"
        self._record_exchange(
            HttpExchange(
                request_method=method.upper(),
                request_url=safe_url,
                request_headers=self._build_redacted_headers(headers),
                request_body=self._build_body(req_body),
                auth_profile_id=auth_profile_id,
                error=error_msg,
            )
        )
        raise ScopeViolationError(error_msg)

    def request(
        self,
        method: str,
        url: str,
        *,
        auth_profile: DecryptedAuthProfile | None = None,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        json: Any | None = None,
        data: Mapping[str, Any] | None = None,
        content: bytes | str | None = None,
        follow_redirects: bool = False,
    ) -> httpx.Response:
        """Send an HTTP request with scope lock, auth injection, rate cap, and logging."""
        current_method = method.upper()
        current_url = str(url)
        if params:
            parsed = urlsplit(current_url)
            pairs = parse_qsl(parsed.query, keep_blank_values=True)
            for k, v in params.items():
                pairs.append((str(k), str(v)))
            current_url = urlunsplit(
                (
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    urlencode(pairs, doseq=True),
                    parsed.fragment,
                )
            )

        current_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        current_url, current_headers = _apply_auth_profile(
            auth_profile, current_url, current_headers
        )
        auth_profile_id = auth_profile.id if auth_profile is not None else None
        raw_req_body = _serialize_request_body(content, json, data)

        self._ensure_in_scope(
            current_method,
            current_url,
            current_headers,
            raw_req_body,
            auth_profile_id,
        )

        current_json = json
        current_data = data
        current_content = content

        for redirect_hop in range(self.max_redirects + 1):
            response = self._send_with_retries(
                current_method,
                current_url,
                current_headers,
                raw_req_body,
                auth_profile_id,
                json_body=current_json,
                data=current_data,
                content=current_content,
            )

            if response.status_code not in REDIRECT_STATUS_CODES:
                return response

            location = response.headers.get("location")
            if not location:
                return response

            next_url = urljoin(current_url, location)
            # Always block redirects to off-scope hosts, even when follow_redirects=False.
            self._ensure_in_scope(
                current_method,
                next_url,
                current_headers,
                None,
                auth_profile_id,
                is_redirect=True,
            )

            if not follow_redirects:
                return response

            if redirect_hop >= self.max_redirects:
                return response

            if response.status_code == 303 or (
                response.status_code in {301, 302} and current_method not in {"GET", "HEAD"}
            ):
                current_method = "GET"
                current_json = None
                current_data = None
                current_content = None
                raw_req_body = None
            current_url = next_url

        return response

    def _send_with_retries(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        raw_req_body: str | None,
        auth_profile_id: UUID | None,
        *,
        json_body: Any | None = None,
        data: Mapping[str, Any] | None = None,
        content: bytes | str | None = None,
    ) -> httpx.Response:
        safe_url = self._build_redacted_url(url)
        safe_headers = self._build_redacted_headers(headers)
        safe_req_body = self._build_body(raw_req_body)

        last_exc: Exception | None = None
        for attempt in range(self.retries + 1):
            self._acquire_slot()
            start = time.monotonic()
            try:
                response = self._client.request(
                    method,
                    url,
                    headers=headers,
                    json=json_body,
                    data=data,
                    content=content,
                )
            except httpx.TransportError as exc:
                elapsed_ms = int((time.monotonic() - start) * 1000)
                error_text = scrub_secrets(str(exc), self._secret_values) or type(exc).__name__
                self._record_exchange(
                    HttpExchange(
                        request_method=method,
                        request_url=safe_url,
                        request_headers=safe_headers,
                        request_body=safe_req_body,
                        response_time_ms=elapsed_ms,
                        auth_profile_id=auth_profile_id,
                        error=error_text,
                    )
                )
                last_exc = exc
                if attempt >= self.retries:
                    raise
                continue

            elapsed_ms = int((time.monotonic() - start) * 1000)
            resp_headers = self._build_redacted_headers(dict(response.headers.items()))
            resp_body = self._build_body(response.text)
            self._record_exchange(
                HttpExchange(
                    request_method=method,
                    request_url=safe_url,
                    request_headers=safe_headers,
                    request_body=safe_req_body,
                    response_status=response.status_code,
                    response_headers=resp_headers,
                    response_body=resp_body,
                    response_time_ms=elapsed_ms,
                    auth_profile_id=auth_profile_id,
                )
            )
            return response

        assert last_exc is not None
        raise last_exc

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("POST", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("PATCH", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("DELETE", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("OPTIONS", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("HEAD", url, **kwargs)

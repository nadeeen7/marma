"""Shared upstream HTTP error classification and diagnostic logging helpers."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from urllib.parse import urlsplit

import httpx

from engine.http_client import scrub_secrets

logger = logging.getLogger("marma.upstream")


def extract_host_port(url: str) -> tuple[str, int | None]:
    """Return (host, port) for logging and user-facing error messages without credentials."""
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return ("unknown", None)

    host = parsed.hostname or "unknown"
    try:
        port = parsed.port
    except ValueError:
        port = None

    if port is None:
        if parsed.scheme == "http":
            port = 80
        elif parsed.scheme == "https":
            port = 443
    return (host, port)


def format_host_port(url: str) -> str:
    """Format host:port safely for messages."""
    host, port = extract_host_port(url)
    return f"{host}:{port}" if port is not None else host


def classify_httpx_error(
    exc: Exception,
    *,
    url: str,
    service_name: str,
    operation: str,
    secret_values: Sequence[str] = (),
    request_id: str | None = None,
) -> tuple[int, str, str]:
    """Log an upstream failure safely and return (http_status, category, user_message)."""
    host, port = extract_host_port(url)
    target_label = f"{host}:{port}" if port is not None else host
    exc_name = type(exc).__name__
    safe_exc = scrub_secrets(str(exc), secret_values)

    logger.warning(
        "Upstream failure request_id=%s service=%s operation=%s host=%s port=%s "
        "error_type=%s detail=%s",
        request_id or "-",
        service_name,
        operation,
        host,
        port if port is not None else "-",
        exc_name,
        safe_exc,
    )

    if isinstance(exc, httpx.ConnectError):
        return (
            502,
            "upstream_connection_refused",
            f"Cannot reach {service_name} at {target_label} (connection refused). "
            "Verify the target service is running and reachable.",
        )

    if isinstance(exc, httpx.TimeoutException):
        return (
            504,
            "upstream_timeout",
            f"{service_name.capitalize()} at {target_label} timed out during {operation}. "
            "Try again or check target responsiveness.",
        )

    if isinstance(exc, httpx.InvalidURL):
        return (
            400,
            "invalid_url",
            f"Invalid {service_name} URL.",
        )

    if isinstance(exc, (httpx.HTTPError, httpx.TransportError)):
        return (
            502,
            "upstream_unavailable",
            f"{service_name.capitalize()} at {target_label} is unavailable ({exc_name}).",
        )

    return (
        502,
        "upstream_error",
        f"{service_name.capitalize()} request failed ({exc_name}).",
    )

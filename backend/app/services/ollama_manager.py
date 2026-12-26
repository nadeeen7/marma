"""Safe Ollama lifecycle detection, Windows auto-start, and recovery helpers."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

logger = logging.getLogger("marma.ai.ollama")

_START_LOCK = threading.Lock()


@dataclass(frozen=True, slots=True)
class OllamaReadiness:
    """Lightweight readiness snapshot for Ollama and configured models."""

    reachable: bool
    started_by_marma: bool = False
    installed_models: list[str] = field(default_factory=list)
    missing_models: list[str] = field(default_factory=list)
    detail: str | None = None


def find_ollama_executable() -> str | None:
    """Locate the ``ollama`` CLI binary without triggering downloads or side effects."""
    found = shutil.which("ollama")
    if found:
        return found

    if sys.platform == "win32":
        local_appdata = os.getenv("LOCALAPPDATA", "")
        candidates = [
            Path(local_appdata) / "Programs" / "Ollama" / "ollama.exe" if local_appdata else None,
            Path(r"C:\Program Files\Ollama\ollama.exe"),
        ]
        for candidate in candidates:
            if candidate is not None and candidate.is_file():
                return str(candidate)
    return None


def fetch_installed_models(base_url: str, *, timeout: float = 2.0) -> list[str] | None:
    """Return installed model names from ``GET /api/tags``, or ``None`` if unreachable."""
    url = f"{base_url.rstrip('/')}/api/tags"
    try:
        resp = httpx.get(url, timeout=timeout)
    except httpx.HTTPError:
        return None
    if resp.status_code >= 400:
        return None
    try:
        payload = resp.json()
        models = payload.get("models") or []
        return [
            str(m.get("name") or m.get("model")) for m in models if m.get("name") or m.get("model")
        ]
    except (ValueError, TypeError, AttributeError):
        return []


def _model_is_installed(requested: str, installed: list[str]) -> bool:
    req = requested.strip().lower()
    if not req:
        return True
    for name in installed:
        norm = name.strip().lower()
        if norm == req or (":" not in req and norm == f"{req}:latest"):
            return True
    return False


def ensure_ollama_running(
    base_url: str,
    *,
    required_models: list[str] | None = None,
    auto_start: bool = True,
    wait_seconds: float = 6.0,
) -> OllamaReadiness:
    """Verify Ollama reachability, starting it once if installed and not already running."""
    installed = fetch_installed_models(base_url, timeout=1.5)
    if installed is not None:
        missing = [
            m for m in (required_models or []) if m and not _model_is_installed(m, installed)
        ]
        detail = (
            f"Missing Ollama model(s): {', '.join(missing)}. Pull them manually with 'ollama pull'."
            if missing
            else None
        )
        return OllamaReadiness(
            reachable=True,
            started_by_marma=False,
            installed_models=installed,
            missing_models=missing,
            detail=detail,
        )

    if not auto_start:
        return OllamaReadiness(
            reachable=False,
            detail="Ollama is not reachable at the configured URL.",
        )

    with _START_LOCK:
        # Re-check inside lock so concurrent threads never spawn duplicate processes.
        installed = fetch_installed_models(base_url, timeout=1.5)
        if installed is not None:
            missing = [
                m for m in (required_models or []) if m and not _model_is_installed(m, installed)
            ]
            return OllamaReadiness(
                reachable=True,
                started_by_marma=False,
                installed_models=installed,
                missing_models=missing,
            )

        exe = find_ollama_executable()
        if exe is None:
            return OllamaReadiness(
                reachable=False,
                detail="Ollama executable not found. Install Ollama to enable local AI features.",
            )

        creationflags = 0
        if sys.platform == "win32":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
                subprocess, "DETACHED_PROCESS", 0
            )

        try:
            subprocess.Popen(
                [exe, "serve"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
                close_fds=True,
            )
        except OSError as exc:
            logger.warning("Failed to launch Ollama serve: %s", type(exc).__name__)
            return OllamaReadiness(
                reachable=False,
                detail=f"Failed to start local Ollama service ({type(exc).__name__}).",
            )

        deadline = time.monotonic() + max(1.0, wait_seconds)
        while time.monotonic() < deadline:
            installed = fetch_installed_models(base_url, timeout=1.0)
            if installed is not None:
                missing = [
                    m
                    for m in (required_models or [])
                    if m and not _model_is_installed(m, installed)
                ]
                detail = (
                    f"Missing Ollama model(s): {', '.join(missing)}. "
                    "Pull them manually with 'ollama pull'."
                    if missing
                    else None
                )
                return OllamaReadiness(
                    reachable=True,
                    started_by_marma=True,
                    installed_models=installed,
                    missing_models=missing,
                    detail=detail,
                )
            time.sleep(0.4)

    return OllamaReadiness(
        reachable=False,
        detail="Started Ollama but API did not become ready within startup timeout.",
    )

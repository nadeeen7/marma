import logging
import os
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import uuid4

import httpx
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.api import api_router
from app.core.config import settings
from app.db.session import engine
from app.services.ollama_manager import ensure_ollama_running

logger = logging.getLogger("marma.app")


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Non-blocking startup hook that ensures local Ollama is ready if installed."""
    provider = (os.getenv("AI_PROVIDER") or settings.ai_provider or "ollama").strip().lower()
    if provider == "ollama" and os.getenv("PYTEST_CURRENT_TEST") is None:
        base_url = (os.getenv("OLLAMA_BASE_URL") or settings.ollama_base_url).rstrip("/")
        required = [
            os.getenv("OLLAMA_EXPLAIN_MODEL") or settings.ollama_explain_model,
            os.getenv("OLLAMA_FIX_MODEL") or settings.ollama_fix_model,
        ]
        threading.Thread(
            target=ensure_ollama_running,
            args=(base_url,),
            kwargs={"required_models": [m for m in required if m], "auto_start": True},
            daemon=True,
        ).start()
    yield


app = FastAPI(title=settings.app_name, version="0.1.0", lifespan=_lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def attach_request_id(request: Request, call_next):  # type: ignore[no-untyped-def]
    """Preserve incoming X-Request-ID or generate one for diagnostic correlation."""
    request_id = request.headers.get("X-Request-ID") or uuid4().hex
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response


@app.exception_handler(OperationalError)
async def database_operational_error_handler(
    request: Request, exc: OperationalError
) -> JSONResponse:
    """Return a clean 503 when PostgreSQL is unreachable without leaking credentials."""
    request_id = getattr(request.state, "request_id", "-")
    logger.error(
        "Database unavailable request_id=%s path=%s error_type=%s",
        request_id,
        request.url.path,
        type(exc).__name__,
    )
    return JSONResponse(
        status_code=503,
        content={
            "detail": (
                "Database is unavailable. Verify PostgreSQL is running and DATABASE_URL is valid."
            )
        },
        headers={"X-Request-ID": str(request_id)},
    )


app.include_router(api_router)


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    """Liveness endpoint used by the frontend and smoke tests."""
    return {"status": "ok"}


def _check_database() -> dict[str, str | None]:
    if engine is None:
        return {"status": "unavailable", "detail": "DATABASE_URL is not configured."}
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"status": "ok", "detail": None}
    except Exception as exc:
        logger.warning("Health check database failure error_type=%s", type(exc).__name__)
        return {"status": "unavailable", "detail": "Database connection failed."}


def _check_ai_service() -> dict[str, object]:
    provider = (settings.ai_provider or "ollama").strip().lower()
    if provider == "anthropic":
        if settings.anthropic_api_key.strip():
            return {
                "status": "ok",
                "provider": "anthropic",
                "optional": True,
                "detail": None,
            }
        return {
            "status": "unconfigured",
            "provider": "anthropic",
            "optional": True,
            "detail": "ANTHROPIC_API_KEY is not set (optional AI features disabled).",
        }

    base_url = (os.getenv("OLLAMA_BASE_URL") or settings.ollama_base_url).rstrip("/")
    explain_model = os.getenv("OLLAMA_EXPLAIN_MODEL") or settings.ollama_explain_model
    fix_model = os.getenv("OLLAMA_FIX_MODEL") or settings.ollama_fix_model
    try:
        resp = httpx.get(f"{base_url}/api/tags", timeout=1.5)
        if resp.status_code < 400:
            payload = resp.json()
            installed = [
                str(m.get("name") or m.get("model"))
                for m in (payload.get("models") or [])
                if m.get("name") or m.get("model")
            ]
            missing = [
                req
                for req in (explain_model, fix_model)
                if req
                and not any(
                    inst.lower() == req.lower()
                    or (":" not in req and inst.lower() == f"{req.lower()}:latest")
                    for inst in installed
                )
            ]
            if missing:
                return {
                    "status": "model_missing",
                    "provider": "ollama",
                    "optional": True,
                    "detail": (
                        f"Ollama is running, but model(s) not installed: {', '.join(missing)}."
                    ),
                }
            return {
                "status": "ok",
                "provider": "ollama",
                "optional": True,
                "detail": None,
            }
        return {
            "status": "unavailable",
            "provider": "ollama",
            "optional": True,
            "detail": (
                f"Ollama returned HTTP {resp.status_code} (optional AI features unavailable)."
            ),
        }
    except httpx.TimeoutException:
        return {
            "status": "timeout",
            "provider": "ollama",
            "optional": True,
            "detail": "Ollama health check timed out (optional AI features unavailable).",
        }
    except httpx.HTTPError:
        return {
            "status": "unavailable",
            "provider": "ollama",
            "optional": True,
            "detail": "Ollama is not reachable (optional AI features unavailable).",
        }


@app.get("/health/details", tags=["system"])
def health_details() -> JSONResponse:
    """Detailed readiness check distinguishing backend, database, and optional AI availability."""
    db_status = _check_database()
    ai_status = _check_ai_service()

    if db_status["status"] != "ok":
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "backend": {"status": "ok"},
                "database": db_status,
                "ai_service": ai_status,
            },
        )

    overall = "ok" if ai_status["status"] == "ok" else "degraded"
    return JSONResponse(
        status_code=200,
        content={
            "status": overall,
            "backend": {"status": "ok"},
            "database": db_status,
            "ai_service": ai_status,
        },
    )

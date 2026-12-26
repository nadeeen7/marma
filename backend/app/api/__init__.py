from fastapi import APIRouter

from app.api import (
    auth_profiles,
    checks,
    endpoints,
    findings,
    intelligence,
    projects,
    replay,
    reports,
    scans,
    settings,
    targets,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(projects.router)
api_router.include_router(targets.router)
api_router.include_router(auth_profiles.router)
api_router.include_router(endpoints.router)
api_router.include_router(checks.router)
api_router.include_router(scans.router)
api_router.include_router(findings.router)
api_router.include_router(replay.router)
api_router.include_router(reports.router)
api_router.include_router(settings.router)
api_router.include_router(intelligence.router)

__all__ = ["api_router"]

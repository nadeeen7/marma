"""Minimal intentionally vulnerable FastAPI app for local CI self-scan demos.

NEVER deploy this outside an isolated local CI/test environment.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

app = FastAPI(title="Marma Demo Vulnerable API", version="0.1.0")

# Intentional CORS misconfiguration (wildcard + credentials).
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root() -> dict[str, str]:
    return {"service": "marma-demo-api", "status": "ok"}


@app.get("/users/debug")
def debug_users() -> dict[str, object]:
    # Intentional excessive data exposure for CI SARIF demo.
    return {
        "users": [
            {
                "id": 1,
                "username": "demo-user",
                "email": "demo@example.test",
                "password": "demo-not-a-real-password",
                "api_secret": "demo-not-a-real-secret",
            }
        ]
    }


@app.post("/echo")
async def echo(request: Request) -> JSONResponse:
    raw = await request.body()
    if b"malformed" in raw:
        return PlainTextResponse(
            'Traceback (most recent call last):\n  File "app.py", line 47, in echo\n'
            "ValueError: invalid JSON payload",
            status_code=500,
        )
    return JSONResponse({"received": True})

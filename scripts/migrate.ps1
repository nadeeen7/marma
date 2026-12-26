# Runs Alembic migrations against DATABASE_URL from .env.
param(
    [string]$Revision = "head"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$BackendDir = Join-Path $RepoRoot "backend"
$PythonExe = Join-Path $BackendDir "venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    throw "Backend Python executable not found at $PythonExe"
}

Push-Location $BackendDir
try {
    & $PythonExe -m alembic upgrade $Revision
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    Pop-Location
}

# Runs the Marma accuracy benchmark against local vulnerable lab containers.
# Requires Docker Desktop (`docker compose --profile lab up -d`).
param(
    [string[]]$Targets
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
    if ($Targets -and $Targets.Count -gt 0) {
        & $PythonExe -m engine.benchmark --targets @Targets
    } else {
        & $PythonExe -m engine.benchmark
    }
    exit $LASTEXITCODE
} finally {
    Pop-Location
}

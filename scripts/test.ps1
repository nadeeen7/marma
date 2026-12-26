# Runs backend checks (ruff + pytest) and frontend checks (eslint + prettier + vitest + build),
# and optionally Playwright E2E (-WithE2E when backend + frontend dev servers are running).
param(
    [switch]$BackendOnly,
    [switch]$WithE2E
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$BackendDir = Join-Path $RepoRoot "backend"
$FrontendDir = Join-Path $RepoRoot "frontend"
$PythonExe = Join-Path $BackendDir "venv\Scripts\python.exe"
$RuffExe = Join-Path $BackendDir "venv\Scripts\ruff.exe"

if (-not (Test-Path $PythonExe)) {
    throw "Backend Python executable not found at $PythonExe"
}
if (-not (Test-Path $RuffExe)) {
    throw "Ruff executable not found at $RuffExe"
}

Push-Location $BackendDir
try {
    Write-Host "==> Running ruff check"
    & $RuffExe check .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "==> Running ruff format --check"
    & $RuffExe format --check .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "==> Running pytest (isolated marma_test database)"
    & $PythonExe -m pytest -v
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

if (-not $BackendOnly) {
    Push-Location $FrontendDir
    try {
        Write-Host "==> Running frontend lint"
        npm run lint
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Write-Host "==> Running frontend format:check"
        npm run format:check
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Write-Host "==> Running frontend Vitest suite"
        npm run test
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Write-Host "==> Running frontend build"
        npm run build
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        if ($WithE2E) {
            Write-Host "==> Running Playwright E2E test"
            npx playwright test
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
    } finally {
        Pop-Location
    }
}

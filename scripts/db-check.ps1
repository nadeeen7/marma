# Checks that PostgreSQL is reachable using DATABASE_URL from .env (password masked).
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$BackendDir = Join-Path $RepoRoot "backend"
$PythonExe = Join-Path $BackendDir "venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    throw "Backend virtual environment not found at $PythonExe"
}

$CheckScript = @"
import sys
sys.path.insert(0, r'$BackendDir')
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from app.core.config import settings

if not settings.database_url:
    print('ERROR: DATABASE_URL is not set in .env or the environment.')
    sys.exit(1)

url = make_url(settings.database_url)
print('DATABASE_URL (masked):', url.render_as_string(hide_password=True))
engine = create_engine(settings.database_url, pool_pre_ping=True)
with engine.connect() as conn:
    db_name = conn.execute(text('SELECT current_database()')).scalar_one()
    version = conn.execute(text('SHOW server_version')).scalar_one()
    print(f'OK: Connected to database={db_name} (PostgreSQL {version})')
"@

$CheckScript | & $PythonExe -
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

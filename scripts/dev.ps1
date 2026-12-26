# Starts FastAPI backend (http://127.0.0.1:8000) and Vite frontend (http://localhost:5173).
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$BackendDir = Join-Path $RepoRoot "backend"
$FrontendDir = Join-Path $RepoRoot "frontend"
$PythonExe = Join-Path $BackendDir "venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    throw "Backend Python executable not found at $PythonExe"
}

Write-Host "Checking local Ollama AI service (http://127.0.0.1:11434)..."
$OllamaReady = $false
try {
    $tags = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 2 -ErrorAction Stop
    $OllamaReady = $true
    Write-Host "Ollama is already running; reusing existing service."
} catch {
    $OllamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
    if ($null -eq $OllamaCmd) {
        $Candidate = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
        if (Test-Path $Candidate) { $OllamaCmd = $Candidate }
    } else {
        $OllamaCmd = $OllamaCmd.Source
    }
    if ($OllamaCmd) {
        Write-Host "Ollama not reachable; starting 'ollama serve' in background..."
        Start-Process -FilePath $OllamaCmd -ArgumentList "serve" -WindowStyle Hidden | Out-Null
        for ($i = 0; $i -lt 12; $i++) {
            Start-Sleep -Milliseconds 500
            try {
                Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 1 -ErrorAction Stop | Out-Null
                $OllamaReady = $true
                Write-Host "Ollama is now ready."
                break
            } catch {}
        }
        if (-not $OllamaReady) {
            Write-Warning "Ollama was started but is still warming up; MARMA will continue starting."
        }
    } else {
        Write-Host "Ollama not installed; MARMA will start with optional local AI disabled."
    }
}

Write-Host "Starting Marma backend (http://127.0.0.1:8000) and frontend (http://localhost:5173)..."
Write-Host "Press Ctrl+C to stop both servers."

$BackendProc = Start-Process -FilePath $PythonExe `
    -ArgumentList "-m", "uvicorn", "app.main:app", "--reload", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory $BackendDir `
    -NoNewWindow -PassThru

$FrontendProc = Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run", "dev" `
    -WorkingDirectory $FrontendDir `
    -NoNewWindow -PassThru

try {
    while (-not $BackendProc.HasExited -and -not $FrontendProc.HasExited) {
        Start-Sleep -Milliseconds 500
    }
} finally {
    if ($BackendProc -and -not $BackendProc.HasExited) {
        Stop-Process -Id $BackendProc.Id -Force -ErrorAction SilentlyContinue
    }
    if ($FrontendProc -and -not $FrontendProc.HasExited) {
        Stop-Process -Id $FrontendProc.Id -Force -ErrorAction SilentlyContinue
    }
}

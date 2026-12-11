# ==============================================================================
# SentinelBank - Platform Cyber Attack | One-Click Launcher
# Starts FastAPI (Port 8000) + Plotly Dash UI (Port 8050) and opens browser
# ==============================================================================
$ErrorActionPreference = "Stop"
$Root = "D:\SentinelBank_Platform"
Set-Location $Root

$PyExe = "$Root\.venv\Scripts\python.exe"
if (-not (Test-Path $PyExe)) {
    throw "Virtual environment not found at $PyExe"
}

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "  SENTINELBANK - PLATFORM CYBER ATTACK | LAUNCHING FULL STACK" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan

# 1. Start FastAPI backend in a dedicated terminal window
Write-Host "[1/3] Starting FastAPI Server (http://127.0.0.1:8000/docs) ..." -ForegroundColor Yellow
Start-Process powershell -ArgumentList @(
    "-NoExit", "-Command",
    "Set-Location '$Root'; `$env:PYTHONPATH='$Root'; & '$PyExe' -m uvicorn api.main:app --host 127.0.0.1 --port 8000"
)

# Wait for FastAPI health check (up to 15 seconds)
$ready = $false
for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep -Seconds 1
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/health" -TimeoutSec 2
        if ($resp.status -eq "healthy") {
            Write-Host "[OK] FastAPI Healthy | Backend: $($resp.database_backend) | Records: $($resp.total_evaluated_final_test_records)" -ForegroundColor Green
            $ready = $true
            break
        }
    } catch { }
}
if (-not $ready) {
    Write-Host "[WARN] FastAPI is still warming up; Dash will connect automatically once ready." -ForegroundColor Yellow
}

# 2. Start Plotly Dash frontend in a dedicated terminal window
Write-Host "[2/3] Starting Plotly Dash Dashboard (http://127.0.0.1:8050) ..." -ForegroundColor Yellow
Start-Process powershell -ArgumentList @(
    "-NoExit", "-Command",
    "Set-Location '$Root'; `$env:PYTHONPATH='$Root'; & '$PyExe' dashboard\app.py"
)

Start-Sleep -Seconds 3

# 3. Open both Dash Dashboard and FastAPI Swagger Docs in default browser
Write-Host "[3/3] Opening Platform Cyber Attack in Browser ..." -ForegroundColor Green
Start-Process "http://127.0.0.1:8050"
Start-Process "http://127.0.0.1:8000/docs"

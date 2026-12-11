$ErrorActionPreference = "Stop"
Set-Location "D:\SentinelBank_Platform"
$venvPy = "D:\SentinelBank_Platform\.venv\Scripts\python.exe"
$dbUri  = "sqlite:///D:/SentinelBank_Platform/mlops/mlflow.db"
$artUri = "file:///D:/SentinelBank_Platform/mlops/mlartifacts"

# Stop any stale process on port 5000
Get-NetTCPConnection -LocalPort 5000 -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty OwningProcess -Unique |
    ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }

Write-Host "Starting MLflow Tracking & Model Registry Server on http://127.0.0.1:5000 ..." -ForegroundColor Cyan
Start-Process -FilePath $venvPy -ArgumentList @(
    "-m", "mlflow", "server",
    "--backend-store-uri", $dbUri,
    "--default-artifact-root", $artUri,
    "--host", "127.0.0.1",
    "--port", "5000"
) -WorkingDirectory "D:\SentinelBank_Platform" -WindowStyle Minimized

$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $resp = Invoke-WebRequest -Uri "http://127.0.0.1:5000" -UseBasicParsing -TimeoutSec 2
        if ($resp.StatusCode -eq 200) { $ready = $true; break }
    } catch {}
}

if ($ready) {
    Write-Host "[OK] MLflow UI Online -> http://127.0.0.1:5000" -ForegroundColor Green
    Start-Process "http://127.0.0.1:5000"
} else {
    Write-Host "[WARN] MLflow is still booting. Check http://127.0.0.1:5000 in 5 seconds." -ForegroundColor Yellow
}

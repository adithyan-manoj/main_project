param(
    [int]$ApiPort = 8090,
    [int]$UiPort = 5174,
    [switch]$Restart
)

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $ProjectRoot "venv\Scripts\python.exe"
$DashboardDir = Join-Path $ProjectRoot "server\dashboard"

function Test-PortInUse {
    param([int]$Port)
    $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    return ($null -ne $conn)
}

function Stop-PortListener {
    param([int]$Port)
    $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    foreach ($c in $conns) {
        if ($c.OwningProcess -gt 0) {
            Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
            Write-Host "[STOPPED] Freed port $Port (PID $($c.OwningProcess))" -ForegroundColor Yellow
        }
    }
}

if (-not (Test-Path $VenvPython)) {
    Write-Host "[ERROR] venv not found at $VenvPython" -ForegroundColor Red
    exit 1
}

if (-not (Test-Path (Join-Path $DashboardDir "node_modules"))) {
    Write-Host "[SETUP] Installing server dashboard npm dependencies (one-time)..." -ForegroundColor Yellow
    Set-Location -LiteralPath $DashboardDir
    npm install
    if ($LASTEXITCODE -ne 0) { exit 1 }
    Set-Location -LiteralPath $ProjectRoot
}

if ($Restart) {
    Stop-PortListener -Port $ApiPort
    Stop-PortListener -Port $UiPort
    Start-Sleep -Seconds 1
}

if (Test-PortInUse -Port $ApiPort) {
    Write-Host "[SKIP] Server Dashboard API is already running on http://127.0.0.1:$ApiPort" -ForegroundColor Green
} else {
    $ApiCmd = @"
`$Host.UI.RawUI.WindowTitle = 'FedThreat [SERVER-API] FastAPI (:$ApiPort)'
Set-Location -LiteralPath '$ProjectRoot'
`$env:PYTHONPATH = '.'
& '$VenvPython' -m uvicorn server.dashboard_api:app --reload --host 127.0.0.1 --port $ApiPort
"@
    Start-Process powershell -ArgumentList "-NoExit", "-Command", $ApiCmd
    Start-Sleep -Seconds 2
}

if (Test-PortInUse -Port $UiPort) {
    Write-Host "[SKIP] Server Dashboard UI is already running on http://localhost:$UiPort (avoiding vite:command-lock)" -ForegroundColor Green
} else {
    $UiCmd = @"
`$Host.UI.RawUI.WindowTitle = 'FedThreat [SERVER-UI] Coordinator Dashboard (:$UiPort)'
Set-Location -LiteralPath '$DashboardDir'
npm run dev -- --port $UiPort
"@
    Start-Process powershell -ArgumentList "-NoExit", "-Command", $UiCmd
}

Write-Host ""
Write-Host "Server Coordinator Dashboard ready!" -ForegroundColor Green
Write-Host "  Server Dashboard UI : http://localhost:$UiPort" -ForegroundColor White
Write-Host "  Server Dashboard API: http://127.0.0.1:$ApiPort/docs" -ForegroundColor White
Write-Host "  (Use -Restart to force restart if needed)" -ForegroundColor Gray

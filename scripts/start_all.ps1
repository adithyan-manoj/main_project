param(
    [int]$NumRounds = 3,
    [int]$MinClients = 1,
    [int]$ServerPort = 8080,
    [int]$ApiPort = 8000,
    [switch]$ForceCpu,
    [switch]$WithServerDashboard
)

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $ProjectRoot "venv\Scripts\python.exe"
$FrontendDir = Join-Path $ProjectRoot "client\frontend"

if (-not (Test-Path $VenvPython)) {
    Write-Host "[ERROR] venv not found at $VenvPython" -ForegroundColor Red
    exit 1
}

if (-not (Test-Path (Join-Path $FrontendDir "node_modules"))) {
    Write-Host "[ERROR] Frontend node_modules missing. Run 'npm install' in client\frontend first." -ForegroundColor Red
    exit 1
}

$CpuPrefix = if ($ForceCpu) { '$env:CUDA_VISIBLE_DEVICES = ""; ' } else { '' }

Write-Host ""
Write-Host "=============================================================" -ForegroundColor Cyan
Write-Host "  LAUNCHING FEDTHREAT STACK (3 PowerShell Windows)" -ForegroundColor Cyan
Write-Host "=============================================================" -ForegroundColor Cyan
Write-Host "Server (Flower gRPC) : 127.0.0.1:$ServerPort (rounds=$NumRounds, min_clients=$MinClients)"
Write-Host "Client API (FastAPI) : http://127.0.0.1:$ApiPort  (docs: /docs)"
Write-Host "Dashboard (React)    : http://localhost:5173"
if ($ForceCpu) {
    Write-Host "GPU Mode             : Forced CPU (CUDA_VISIBLE_DEVICES='')" -ForegroundColor Yellow
} else {
    Write-Host "GPU Mode             : Auto (RTX 3050 CUDA available)" -ForegroundColor Green
}
Write-Host ""

# Window 1: Central Flower Aggregator Server
$ServerCmd = @"
`$Host.UI.RawUI.WindowTitle = 'FedThreat [1] Flower Server (:$ServerPort)'
Set-Location -LiteralPath '$ProjectRoot'
$CpuPrefix`$env:PYTHONPATH = '.'
`$env:FEDTHREAT_SERVER_HOST = '127.0.0.1'
`$env:FEDTHREAT_SERVER_PORT = '$ServerPort'
`$env:FEDTHREAT_NUM_ROUNDS = '$NumRounds'
`$env:FEDTHREAT_MIN_FIT_CLIENTS = '$MinClients'
`$env:FEDTHREAT_MIN_AVAILABLE_CLIENTS = '$MinClients'
& '$VenvPython' 'server\server.py'
"@

# Window 2: Edge Client FastAPI Backend
$ApiCmd = @"
`$Host.UI.RawUI.WindowTitle = 'FedThreat [2] Edge FastAPI (:$ApiPort)'
Set-Location -LiteralPath '$ProjectRoot'
$CpuPrefix`$env:PYTHONPATH = '.;client'
`$env:FEDTHREAT_SERVER_ADDRESS = '127.0.0.1:$ServerPort'
& '$VenvPython' -m uvicorn client.edge.main:app --reload --host 127.0.0.1 --port $ApiPort
"@

# Window 3: React SOC Dashboard
$UiCmd = @"
`$Host.UI.RawUI.WindowTitle = 'FedThreat [3] React Dashboard (:5173)'
Set-Location -LiteralPath '$FrontendDir'
npm run dev
"@

Start-Process powershell -ArgumentList "-NoExit", "-Command", $ServerCmd
Start-Sleep -Seconds 2
Start-Process powershell -ArgumentList "-NoExit", "-Command", $ApiCmd
Start-Sleep -Seconds 2
Start-Process powershell -ArgumentList "-NoExit", "-Command", $UiCmd

if ($WithServerDashboard) {
    Start-Sleep -Seconds 1
    & (Join-Path $PSScriptRoot "start_server_dashboard.ps1")
}

Write-Host ""
Write-Host "Launched all 3 core windows!" -ForegroundColor Green
Write-Host "Wait ~5-10 seconds for FastAPI sensors + ChromaDB to finish loading, then open:"
Write-Host "  Client Dashboard : http://localhost:5173" -ForegroundColor White
if ($WithServerDashboard) {
    Write-Host "  Server Dashboard : http://localhost:5174" -ForegroundColor White
    Write-Host "  Server API Docs  : http://127.0.0.1:8090/docs" -ForegroundColor White
}
Write-Host "  Client API Health: http://127.0.0.1:$ApiPort/api/sensor_health" -ForegroundColor White
Write-Host "  Client API Docs  : http://127.0.0.1:$ApiPort/docs" -ForegroundColor White
Write-Host ""
Write-Host "To stop everything, press Ctrl+C (or close) each of the 3 spawned windows." -ForegroundColor Gray

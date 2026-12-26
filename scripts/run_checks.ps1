param(
    [switch]$WithFederation
)

$ErrorActionPreference = "Continue"

# Resolve project root regardless of where the script is called from
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $ProjectRoot "venv\Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Host "[FAIL] Virtual environment Python not found at: $VenvPython" -ForegroundColor Red
    exit 1
}

Set-Location $ProjectRoot
$Results = @()

function Add-Result {
    param([string]$Name, [bool]$Passed, [string]$Detail = "")
    $script:Results += [PSCustomObject]@{
        Check  = $Name
        Status = if ($Passed) { "PASS" } else { "FAIL" }
        Detail = $Detail
    }
}

Write-Host ""
Write-Host "=============================================================" -ForegroundColor Cyan
Write-Host "  FEDTHREAT SYSTEM VERIFICATION (Windows / RTX 3050)" -ForegroundColor Cyan
Write-Host "=============================================================" -ForegroundColor Cyan
Write-Host "Project Root: $ProjectRoot"
Write-Host "Python Venv : $VenvPython"
Write-Host ""

# -------------------------------------------------------------
# 1. File & Environment Preflight Check
# -------------------------------------------------------------
Write-Host "[1/5] Checking files, weights, ChromaDB, and frontend..." -ForegroundColor Yellow

$RequiredFiles = @(
    "client\models\xgboost\xgboost_baseline.json",
    "client\models\xgboost\xgboost_auth.json",
    "client\models\xgboost\xgboost_auth_scaler.pkl",
    "client\models\xgboost\xgboost_endpoint.json",
    "client\models\xgboost\xgboost_endpoint_scaler.pkl",
    "client\models\xgboost\xgboost_web.json",
    "client\models\xgboost\xgboost_web_scaler.pkl",
    "client\models\xgboost\xgboost_cloud.json",
    "client\models\xgboost\xgboost_cloud_scaler.pkl",
    "client\models\securebert_lora\adapter_model.safetensors",
    "client\models\securebert_lora\adapter_config.json",
    "server\models\global_lora_base\adapter_model.safetensors",
    "server\models\global_lora_base\adapter_config.json",
    "client\frontend\node_modules"
)

$Missing = @()
foreach ($rel in $RequiredFiles) {
    $full = Join-Path $ProjectRoot $rel
    if (-not (Test-Path $full)) {
        $Missing += $rel
    }
}

$ChromaOk = (Test-Path (Join-Path $ProjectRoot "client\data\MITRE_ATTACK\chroma_db")) -or `
            (Test-Path (Join-Path $ProjectRoot "Data\MITRE_ATTACK\chroma_db"))
if (-not $ChromaOk) {
    $Missing += "Data\MITRE_ATTACK\chroma_db (or client\data\MITRE_ATTACK\chroma_db)"
}

if ($Missing.Count -eq 0) {
    Write-Host "  [OK] All weights, ChromaDB, and frontend node_modules present." -ForegroundColor Green
    Add-Result "Preflight Files" $true "All weights + ChromaDB + node_modules found"
} else {
    Write-Host "  [MISSING]:" -ForegroundColor Red
    foreach ($m in $Missing) { Write-Host "    - $m" -ForegroundColor Red }
    Add-Result "Preflight Files" $false ("Missing " + $Missing.Count + " item(s)")
}

# -------------------------------------------------------------
# 2. GPU / CUDA Check
# -------------------------------------------------------------
Write-Host ""
Write-Host "[2/5] Checking PyTorch & NVIDIA CUDA GPU..." -ForegroundColor Yellow
$CudaOutput = & $VenvPython -c "import torch; print(torch.__version__, '| CUDA:', torch.cuda.is_available(), '| GPU:', torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'CPU only')" 2>&1
$CudaExit = $LASTEXITCODE
Write-Host "  $CudaOutput"
if ($CudaExit -eq 0 -and ($CudaOutput -match "CUDA: True")) {
    Add-Result "PyTorch CUDA GPU" $true "$CudaOutput"
} elseif ($CudaExit -eq 0) {
    Add-Result "PyTorch CUDA GPU" $false "CUDA is False (running CPU only)"
} else {
    Add-Result "PyTorch CUDA GPU" $false "PyTorch import failed"
}

# -------------------------------------------------------------
# 3. Server & SQLite Registry Unit Tests
# -------------------------------------------------------------
Write-Host ""
Write-Host "[3/7] Running Server & SQLite Registry test (server\test_server.py)..." -ForegroundColor Yellow
$env:PYTHONPATH = "."
& $VenvPython "server\test_server.py"
$ServerExit = $LASTEXITCODE
Add-Result "Server Unit Tests" ($ServerExit -eq 0) "exit code $ServerExit"

# -------------------------------------------------------------
# 4. TA-CSFedAvg++ Selector & FLoRAStrategy Tests
# -------------------------------------------------------------
Write-Host ""
Write-Host "[4/7] Running TA-CSFedAvg++ Selector tests (server\test_client_selector.py)..." -ForegroundColor Yellow
$env:PYTHONPATH = "."
& $VenvPython "server\test_client_selector.py"
$SelectorExit = $LASTEXITCODE
Add-Result "TA-CSFedAvg++ Selector" ($SelectorExit -eq 0) "exit code $SelectorExit"

Write-Host ""
Write-Host "[5/7] Running FLoRAStrategy integration tests (server\test_flora_strategy.py)..." -ForegroundColor Yellow
$env:PYTHONPATH = "."
& $VenvPython "server\test_flora_strategy.py"
$StrategyExit = $LASTEXITCODE
Add-Result "FLoRAStrategy Integration" ($StrategyExit -eq 0) "exit code $StrategyExit"

# -------------------------------------------------------------
# 6. Client Multi-Sensor XGBoost + Temporal Correlator Test
# -------------------------------------------------------------
Write-Host ""
Write-Host "[6/7] Running 5-Sensor XGBoost + Correlator test (client\edge\test_correlator.py)..." -ForegroundColor Yellow
$env:PYTHONPATH = ".;client"
& $VenvPython "client\edge\test_correlator.py"
$CorrelatorExit = $LASTEXITCODE
Add-Result "XGBoost + Correlator" ($CorrelatorExit -eq 0) "exit code $CorrelatorExit"

# -------------------------------------------------------------
# 7. Private ChromaDB RAG Engine Test
# -------------------------------------------------------------
Write-Host ""
Write-Host "[7/7] Running Private RAG test (client\edge\test_engines.py)..." -ForegroundColor Yellow
$env:PYTHONPATH = ".;client"
& $VenvPython "client\edge\test_engines.py"
$RagExit = $LASTEXITCODE
Add-Result "RAG Engine (ChromaDB)" ($RagExit -eq 0) "exit code $RagExit"

# -------------------------------------------------------------
# Optional: Live Federation Round Test (only if -WithFederation)
# -------------------------------------------------------------
if ($WithFederation) {
    Write-Host ""
    Write-Host "[BONUS] Running Live Federated Round test (client\edge\test_federation.py)..." -ForegroundColor Yellow
    Write-Host "  (Requires server\server.py already running on 127.0.0.1:8080)" -ForegroundColor Gray
    $env:PYTHONPATH = ".;client"
    $env:FEDTHREAT_SERVER_ADDRESS = "127.0.0.1:8080"
    & $VenvPython "client\edge\test_federation.py"
    $FedExit = $LASTEXITCODE
    Add-Result "Live FL Round" ($FedExit -eq 0) "exit code $FedExit"
} else {
    Write-Host ""
    Write-Host "[SKIP] Live FL round test skipped. Run with -WithFederation while server.py is running." -ForegroundColor Gray
}

# -------------------------------------------------------------
# Summary Table
# -------------------------------------------------------------
Write-Host ""
Write-Host "=============================================================" -ForegroundColor Cyan
Write-Host "  SUMMARY" -ForegroundColor Cyan
Write-Host "=============================================================" -ForegroundColor Cyan
$Results | Format-Table -AutoSize

$FailedCount = ($Results | Where-Object { $_.Status -eq "FAIL" }).Count
if ($FailedCount -eq 0) {
    Write-Host "All checks PASSED." -ForegroundColor Green
    exit 0
} else {
    Write-Host "$FailedCount check(s) FAILED. Check the output above." -ForegroundColor Red
    exit 1
}

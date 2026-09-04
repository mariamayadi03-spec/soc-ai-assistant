[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$CheckOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$pythonPath = Join-Path $projectRoot ".venv\Scripts\python.exe"
$workerPath = Join-Path $projectRoot "src\run_service_bus_worker.py"
$ollamaCheckPath = Join-Path $projectRoot "src\run_live_ai_dry_run.py"

if (-not (Test-Path -LiteralPath $pythonPath -PathType Leaf)) {
    throw "PROJECT_PYTHON_NOT_AVAILABLE"
}
if ($null -eq (Get-Command az -ErrorAction SilentlyContinue)) {
    throw "AZURE_CLI_NOT_AVAILABLE"
}

$activeSubscriptionId = (& az account show --query id -o tsv 2>$null).Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($activeSubscriptionId)) {
    throw "AZURE_CLI_AUTHENTICATION_REQUIRED"
}

$env:SOC_AI_SUBSCRIPTION_ID = $activeSubscriptionId
$env:SOC_AI_RESOURCE_GROUP = "MariamAyadi"
$env:SOC_AI_WORKSPACE_NAME = "mariam-law2"
$env:SOC_AI_WORKSPACE_ALIAS = "mariam-law2-lab"
$env:SOC_AI_APPROVED_RULE_ID = "1ab9614d-7643-4618-85a6-28570bbc7081"
$env:SOC_AI_CHAT_MODEL = "phi4-mini"
$env:SOC_AI_EMBEDDING_MODEL = "embeddinggemma"
$env:SOC_AI_OLLAMA_ENDPOINT = "http://127.0.0.1:11434"
$env:SOC_AI_OLLAMA_TIMEOUT_SECONDS = "180"
$env:SOC_AI_KNOWLEDGE_BASE = Join-Path $projectRoot "knowledge_base"
$env:SOC_AI_RUNTIME_DIRECTORY = Join-Path $projectRoot ".runtime"
$env:SOC_AI_IDEMPOTENCY_DB_PATH = Join-Path $projectRoot ".runtime\worker\automation\idempotency.sqlite3"
$env:SOC_AI_WORKER_RECEIPT_DIRECTORY = Join-Path $projectRoot ".runtime\worker\automation\receipts"
$env:SOC_AI_SERVICE_BUS_NAMESPACE = "sb-soc-ai-mariam-20260903200212.servicebus.windows.net"
$env:SOC_AI_SERVICE_BUS_QUEUE = "soc-ai-triage"
$env:SOC_AI_SERVICE_BUS_AUTH = "azure-cli"
$env:SOC_AI_SERVICE_BUS_MAX_WAIT_SECONDS = "20"
$env:SOC_AI_SERVICE_BUS_MAX_DELIVERY_ATTEMPTS = "3"
$env:SOC_AI_SERVICE_BUS_LOCK_RENEWAL_SECONDS = "300"
$env:SOC_AI_SERVICE_BUS_MAX_MESSAGE_BYTES = "65536"
$env:SOC_AI_ENABLE_LIVE_SERVICE_BUS = "true"
$env:SOC_AI_SENTINEL_COMMENT_MARKER = "SOC-AI-TRIAGE-V2"
$env:SOC_AI_WORKER_POLL_SECONDS = "20"
$env:SOC_AI_WORKER_EMPTY_QUEUE_DELAY_SECONDS = "5"
$env:SOC_AI_WORKER_RETRY_INITIAL_SECONDS = "2"
$env:SOC_AI_WORKER_RETRY_MAX_SECONDS = "30"

if ($DryRun) {
    $env:SOC_AI_ENABLE_SENTINEL_WRITEBACK = "true"
    $env:SOC_AI_SENTINEL_WRITEBACK_MODE = "dry-run"
    $workerArguments = @("--continuous", "--dry-run", "--live-service-bus")
}
else {
    $env:SOC_AI_ENABLE_SENTINEL_WRITEBACK = "true"
    $env:SOC_AI_SENTINEL_WRITEBACK_MODE = "publish"
    $workerArguments = @("--continuous", "--live-service-bus", "--publish-comment")
}

$requiredWorkerVariables = @(
    "SOC_AI_SUBSCRIPTION_ID",
    "SOC_AI_RESOURCE_GROUP",
    "SOC_AI_WORKSPACE_NAME",
    "SOC_AI_WORKSPACE_ALIAS",
    "SOC_AI_APPROVED_RULE_ID",
    "SOC_AI_CHAT_MODEL",
    "SOC_AI_EMBEDDING_MODEL",
    "SOC_AI_OLLAMA_ENDPOINT",
    "SOC_AI_OLLAMA_TIMEOUT_SECONDS",
    "SOC_AI_KNOWLEDGE_BASE",
    "SOC_AI_RUNTIME_DIRECTORY",
    "SOC_AI_IDEMPOTENCY_DB_PATH",
    "SOC_AI_WORKER_RECEIPT_DIRECTORY",
    "SOC_AI_SERVICE_BUS_NAMESPACE",
    "SOC_AI_SERVICE_BUS_QUEUE",
    "SOC_AI_SERVICE_BUS_AUTH",
    "SOC_AI_SERVICE_BUS_MAX_WAIT_SECONDS",
    "SOC_AI_SERVICE_BUS_MAX_DELIVERY_ATTEMPTS",
    "SOC_AI_SERVICE_BUS_LOCK_RENEWAL_SECONDS",
    "SOC_AI_SERVICE_BUS_MAX_MESSAGE_BYTES",
    "SOC_AI_ENABLE_LIVE_SERVICE_BUS",
    "SOC_AI_ENABLE_SENTINEL_WRITEBACK",
    "SOC_AI_SENTINEL_WRITEBACK_MODE",
    "SOC_AI_SENTINEL_COMMENT_MARKER",
    "SOC_AI_WORKER_POLL_SECONDS",
    "SOC_AI_WORKER_EMPTY_QUEUE_DELAY_SECONDS",
    "SOC_AI_WORKER_RETRY_INITIAL_SECONDS",
    "SOC_AI_WORKER_RETRY_MAX_SECONDS"
)
$missingVariableNames = @(
    $requiredWorkerVariables | Where-Object {
        [string]::IsNullOrWhiteSpace(
            [Environment]::GetEnvironmentVariable($_, "Process")
        )
    }
)
if ($missingVariableNames.Count -gt 0) {
    Write-Output "[FAIL] REQUIRED_WORKER_CONFIGURATION_MISSING"
    Write-Output "[INFO] MISSING_VARIABLE_NAMES=$($missingVariableNames -join ',')"
    exit 2
}

try {
    Invoke-RestMethod `
        -Method Get `
        -Uri "http://127.0.0.1:11434/api/tags" `
        -TimeoutSec 5 | Out-Null
}
catch {
    throw "OLLAMA_LOOPBACK_UNAVAILABLE"
}

Push-Location $projectRoot
try {
    & $pythonPath $ollamaCheckPath --check-ollama
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
    if ($CheckOnly) {
        & $pythonPath $workerPath --check-config
        if ($LASTEXITCODE -ne 0) {
            exit $LASTEXITCODE
        }
        Write-Output "[PASS] LAUNCHER_CONFIGURATION_VALID"
        Write-Output "[PASS] AZURE_CLI_AUTHENTICATION_VALID"
        Write-Output "[PASS] OLLAMA_LOOPBACK_AVAILABLE"
        Write-Output "[READY] WORKER_CHECK_ONLY_COMPLETE"
        exit 0
    }
    & $pythonPath $workerPath @workerArguments
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}

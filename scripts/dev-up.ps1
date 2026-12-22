param(
    [string]$Dsn = '',
    [switch]$SetupOnly,
    [switch]$SkipMigrate,
    [switch]$WithWorker,
    [switch]$NoBrowser,
    [string]$Pnpm = ''
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $RepoRoot

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "== $Text ==" -ForegroundColor Cyan
}

function Invoke-Checked([string]$Label, [scriptblock]$Command) {
    Write-Step $Label
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE"
    }
}

function Invoke-Capture([string]$Label, [scriptblock]$Command) {
    Write-Step $Label
    $lines = & $Command 2>&1 | ForEach-Object { $_.ToString() }
    $code = $LASTEXITCODE
    $lines | ForEach-Object { Write-Host $_ }
    if ($code -ne 0) {
        throw "$Label failed with exit code $code"
    }
    return $lines
}

function Resolve-Pnpm {
    if ($Pnpm) {
        if (-not (Test-Path $Pnpm)) {
            throw "Pnpm 不存在: $Pnpm"
        }
        return (Resolve-Path $Pnpm).Path
    }
    $cmd = Get-Command 'pnpm.cmd' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $cmd = Get-Command 'pnpm' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $fallback = 'C:\ws-lionui\.tools\pnpm.cmd'
    if (Test-Path $fallback) { return $fallback }
    throw "找不到 pnpm。请用 -Pnpm 指定，或把 pnpm 加入 PATH。"
}

function Set-DefaultEnv([string]$Name, [string]$Value) {
    if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($Name))) {
        Set-Item -Path "Env:$Name" -Value $Value
    }
}

function Set-AdminClientEnv([string]$ClientID) {
    $envPath = Join-Path $RepoRoot 'web\admin\.env.local'
    $lines = @()
    if (Test-Path $envPath) {
        $lines = @(Get-Content -LiteralPath $envPath)
    }
    $found = $false
    $result = @(foreach ($line in $lines) {
        if ($line -match '^\s*VITE_IAM_ADMIN_CLIENT_ID\s*=') {
            $found = $true
            "VITE_IAM_ADMIN_CLIENT_ID=$ClientID"
        } else {
            $line
        }
    })
    if (-not $found) {
        $result += "VITE_IAM_ADMIN_CLIENT_ID=$ClientID"
    }
    [System.IO.File]::WriteAllLines($envPath, [string[]]$result, [System.Text.UTF8Encoding]::new($false))
    $env:VITE_IAM_ADMIN_CLIENT_ID = $ClientID
    return $envPath
}

function Wait-Port([int]$Port, [int]$TimeoutSeconds = 90) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $listener = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
        if ($listener) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Start-DevWindow([string]$Title, [string]$WorkingDirectory, [string]$Command) {
    $script = "`$Host.UI.RawUI.WindowTitle = '$Title'; Set-Location -LiteralPath '$WorkingDirectory'; $Command"
    Start-Process -FilePath 'powershell.exe' -WorkingDirectory $WorkingDirectory `
        -ArgumentList @('-NoLogo', '-NoProfile', '-NoExit', '-ExecutionPolicy', 'Bypass', '-Command', $script) | Out-Null
}

try {
    if (-not $Dsn) {
        $Dsn = $env:LIONIAM_DB_DSN
    }
    if ([string]::IsNullOrWhiteSpace($Dsn)) {
        throw "缺少数据库 DSN。请在启动后端的同一个 PowerShell 窗口运行 .\setup-admin-client.bat，或先设置 `$env:LIONIAM_DB_DSN。若按 12-测试指南创建，库名是 lioniam_test，例如: .\setup-admin-client.bat -Dsn 'postgres://postgres@127.0.0.1:5432/lioniam_test?sslmode=disable'"
    }
    $env:LIONIAM_DB_DSN = $Dsn

    Set-DefaultEnv 'LIONIAM_ENV' 'development'
    Set-DefaultEnv 'LIONIAM_HTTP_ADDR' '127.0.0.1:8080'
    Set-DefaultEnv 'LIONIAM_PUBLIC_URL' 'http://127.0.0.1:8080'
    Set-DefaultEnv 'LIONIAM_AUTH_UI_BASE_URL' 'http://127.0.0.1:5182/auth'
    Set-DefaultEnv 'LIONIAM_ADMIN_UI_BASE_URL' 'http://127.0.0.1:5180/admin'
    Set-DefaultEnv 'LIONIAM_COOKIE_SECURE' 'false'
    Set-DefaultEnv 'LIONIAM_LOG_FORMAT' 'text'
    Set-DefaultEnv 'LIONIAM_MAIL_BACKEND' 'log'
    Set-DefaultEnv 'LIONIAM_EMAIL_PAYLOAD_KEY' 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY='
    Set-DefaultEnv 'LIONIAM_APP_SECRET_PEPPER' 'lioniam-local-dev-pepper'
    Set-DefaultEnv 'LIONIAM_SIGNING_KEY_PROVIDER' 'file'

    if (-not $SetupOnly) {
        if ([string]::IsNullOrWhiteSpace($env:LIONIAM_SIGNING_KEY_FILE)) {
            $keyPath = Join-Path $RepoRoot '.tmp\dev-signing-key.pem'
            if (-not (Test-Path $keyPath)) {
                New-Item -ItemType Directory -Path (Split-Path $keyPath -Parent) -Force | Out-Null
                Invoke-Checked 'generate dev signing key' {
                    go run ./cmd/lioniam-admin gen-key -out $keyPath -alg RS256
                }
            }
            $env:LIONIAM_SIGNING_KEY_FILE = (Resolve-Path $keyPath).Path
            Set-DefaultEnv 'LIONIAM_SIGNING_KEY_KID' 'dev-v1'
            Set-DefaultEnv 'LIONIAM_SIGNING_KEY_ALG' 'RS256'
        }
        if (-not $SkipMigrate) {
            Invoke-Checked 'migrate up' {
                go run ./cmd/lioniam-migrate -action up -dir ops/migrations/postgres
            }
        }
    }

    $clientLines = Invoke-Capture 'ensure iam-admin client' {
        go run ./cmd/lioniam-admin ensure-admin-client
    }
    $clientLine = $clientLines | Where-Object { $_ -match '^VITE_IAM_ADMIN_CLIENT_ID=' } | Select-Object -Last 1
    if (-not $clientLine) {
        throw "ensure-admin-client 没有输出 VITE_IAM_ADMIN_CLIENT_ID。"
    }
    $clientID = ($clientLine -replace '^VITE_IAM_ADMIN_CLIENT_ID=', '').Trim()
    if (-not $clientID) {
        throw "ensure-admin-client 输出的 client_id 为空。"
    }
    $envPath = Set-AdminClientEnv $clientID
    Write-Host ""
    Write-Host "已写入管理后台配置: $envPath" -ForegroundColor Green
    Write-Host "VITE_IAM_ADMIN_CLIENT_ID=$clientID"

    if ($SetupOnly) {
        Write-Host ""
        Write-Host "仅配置模式完成。请关闭并重新启动管理后台开发服务器，然后重新打开 /admin/dashboard。" -ForegroundColor Yellow
        exit 0
    }

    $busy = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPort -in 8080, 5180, 5182 } |
        Select-Object -ExpandProperty LocalPort -Unique)
    if ($busy.Count -gt 0) {
        throw "以下端口已被占用: $($busy -join ', ')。请先关闭已有服务窗口；如果只需要修正当前登录错误，请运行 .\setup-admin-client.bat 后重启管理后台窗口。"
    }

    $pnpm = Resolve-Pnpm
    $webRoot = Join-Path $RepoRoot 'web'
    Write-Step 'start services'
    Start-DevWindow 'LionIAM backend' $RepoRoot 'go run ./cmd/lioniam'
    if ($WithWorker) {
        Start-DevWindow 'LionIAM worker' $RepoRoot 'go run ./cmd/lioniam-worker'
    }
    Start-DevWindow 'LionIAM auth' $webRoot "& '$pnpm' --filter @lioniam/auth dev"
    Start-DevWindow 'LionIAM admin' $webRoot "& '$pnpm' --filter @lioniam/admin dev"

    $backendReady = Wait-Port 8080 120
    $authReady = Wait-Port 5182 120
    $adminReady = Wait-Port 5180 120
    if (-not ($backendReady -and $authReady -and $adminReady)) {
        Write-Host "服务仍在启动中：backend=$backendReady auth=$authReady admin=$adminReady" -ForegroundColor Yellow
    }
    if (-not $NoBrowser) {
        Start-Process 'http://127.0.0.1:5180/admin/dashboard'
    }
    Write-Host ""
    Write-Host "本地开发环境已启动：" -ForegroundColor Green
    Write-Host "  后端   http://127.0.0.1:8080"
    Write-Host "  认证   http://127.0.0.1:5182/auth/login"
    Write-Host "  管理后台 http://127.0.0.1:5180/admin/dashboard"
    Write-Host "关闭对应的 PowerShell 窗口即可停止服务。"
} catch {
    Write-Host ""
    Write-Host "启动失败: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

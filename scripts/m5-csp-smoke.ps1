param(
    [string]$Pnpm = ''
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$WebRoot = Join-Path $RepoRoot 'web'

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "== $Text ==" -ForegroundColor Cyan
}

function Resolve-Pnpm {
    if ($Pnpm) { return (Resolve-Path $Pnpm).Path }
    $cmd = Get-Command 'pnpm.cmd' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $cmd = Get-Command 'pnpm' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $fallback = 'C:\ws-lionui\.tools\pnpm.cmd'
    if (Test-Path $fallback) { return $fallback }
    throw "找不到 pnpm。请用 -Pnpm 指定。"
}

function Invoke-Native([string]$Label, [scriptblock]$Command) {
    Write-Step $Label
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Command
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE"
    }
}

function Wait-Url([string]$Url, [int]$TimeoutSeconds = 60) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $response = Invoke-WebRequest -UseBasicParsing -Uri $Url -TimeoutSec 5
            if ($response.StatusCode -eq 200) { return $true }
        } catch {
            # preview server is still starting
        }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Assert-SecurityHeaders([string]$Url, [string]$Label) {
    $response = Invoke-WebRequest -UseBasicParsing -Uri $Url -TimeoutSec 10
    $headers = $response.Headers
    $checks = @{
        'Content-Security-Policy' = "frame-ancestors 'none'"
        'X-Frame-Options'         = 'DENY'
        'X-Content-Type-Options'  = 'nosniff'
        'Referrer-Policy'         = 'no-referrer'
    }
    foreach ($name in $checks.Keys) {
        $value = $headers[$name]
        if (-not $value) { throw "$Label 缺少安全头 $name" }
        if ($value -notlike "*$($checks[$name])*") {
            throw "$Label 的 $name 不符合预期: $value"
        }
    }
    Write-Host "  $Label 安全头检查通过" -ForegroundColor Green
}

function Start-Preview([string]$WebRoot, [string]$Pnpm, [string]$Filter, [int]$Port) {
    $command = "Set-Location -LiteralPath '$WebRoot'; & '$Pnpm' --filter $Filter exec vite preview --host 127.0.0.1 --port $Port --strictPort"
    return Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -PassThru `
        -ArgumentList @('-NoLogo', '-NoProfile', '-Command', $command)
}

$authPreview = $null
$adminPreview = $null
try {
    $pnpm = Resolve-Pnpm
    $busy = @(Get-NetTCPConnection -State Listen -LocalPort 5180, 5182 -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty LocalPort -Unique)
    if ($busy.Count -gt 0) {
        throw "5180/5182 已被占用。请关闭已有的后端/前端开发窗口后再运行 CSP 检查。"
    }

    $env:VITE_IAM_ADMIN_CLIENT_ID = if ($env:VITE_IAM_ADMIN_CLIENT_ID) { $env:VITE_IAM_ADMIN_CLIENT_ID } else { 'test-admin-client' }

    Push-Location $WebRoot
    try {
        Invoke-Native 'build auth and admin' { & $pnpm -r build }
    } finally {
        Pop-Location
    }

    Write-Step 'start preview servers with production-style headers'
    $adminPreview = Start-Preview $WebRoot $pnpm '@lioniam/admin' 5180
    $authPreview = Start-Preview $WebRoot $pnpm '@lioniam/auth' 5182
    if (-not (Wait-Url 'http://127.0.0.1:5182/auth/login')) { throw "auth preview did not become ready" }
    if (-not (Wait-Url 'http://127.0.0.1:5180/admin/dashboard')) { throw "admin preview did not become ready" }

    Write-Step 'verify response headers'
    Assert-SecurityHeaders 'http://127.0.0.1:5182/auth/login' 'auth preview'
    Assert-SecurityHeaders 'http://127.0.0.1:5180/admin/dashboard' 'admin preview'

    Push-Location $WebRoot
    try {
        Invoke-Native 'run browser E2E against built assets under CSP' { & $pnpm test:e2e }
    } finally {
        Pop-Location
    }

    Write-Host ""
    Write-Host "生产构建 + CSP 安全头浏览器验证通过。" -ForegroundColor Green
} catch {
    Write-Host ""
    Write-Host "CSP 验证失败: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
} finally {
    foreach ($process in @($authPreview, $adminPreview)) {
        if ($process -and -not $process.HasExited) {
            try {
                & taskkill /PID $process.Id /T /F *> $null
            } catch {
                # Vite may already have exited while a child handle is being released.
            }
        }
    }
}
exit 0

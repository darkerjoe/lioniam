param(
    [string]$NginxExe = '',
    [int]$Port = 8088
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$WebRoot = Join-Path $RepoRoot 'web'

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "== $Text ==" -ForegroundColor Cyan
}

function Resolve-Nginx {
    if ($NginxExe) {
        if (-not (Test-Path $NginxExe)) { throw "Nginx 不存在: $NginxExe" }
        return (Resolve-Path $NginxExe).Path
    }
    $cmd = Get-Command 'nginx.exe' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "找不到 nginx.exe。请下载 Nginx Windows 构建（例如 https://nginx.org/download/nginx-1.30.9.zip），解压后用 -NginxExe 指定。"
}

function Invoke-Native([string]$Label, [scriptblock]$Command) {
    Write-Step $Label
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Command } finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw "$Label failed with exit code $LASTEXITCODE" }
}

function Assert-Header([object]$Response, [string]$Name, [string]$Contains, [string]$Label) {
    $value = $Response.Headers[$Name]
    if (-not $value) { throw "$Label 缺少响应头 $Name" }
    if ($value -notlike "*$Contains*") { throw "$Label 的 $Name 不符合预期: $value" }
}

function Wait-Http([string]$Url, [int]$TimeoutSeconds = 30) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $response = Invoke-WebRequest -UseBasicParsing -Uri $Url -TimeoutSec 5
            if ($response.StatusCode -eq 200) { return $response }
        } catch {
            # Nginx is still starting.
        }
        Start-Sleep -Milliseconds 300
    }
    throw "Nginx 未在 $TimeoutSeconds 秒内就绪: $Url"
}

$nginx = $null
$config = $null
$prefix = $null
$tempBase = $null
$nginxProcess = $null
try {
    $nginx = Resolve-Nginx
    if (-not (Test-Path (Join-Path $WebRoot 'auth\dist\index.html')) -or
        -not (Test-Path (Join-Path $WebRoot 'admin\dist\index.html'))) {
        throw "前端构建产物不存在。请先运行: cd web; pnpm -r build"
    }
    if (Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue) {
        throw "端口 $Port 已被占用"
    }

    $tempBase = Join-Path $env:TEMP ("lioniam-nginx-smoke-" + [guid]::NewGuid().ToString('N'))
    $prefix = Join-Path $tempBase 'run'
    $siteRoot = Join-Path $tempBase 'web'
    New-Item -ItemType Directory -Path $prefix, (Join-Path $siteRoot 'auth'), (Join-Path $siteRoot 'admin') -Force | Out-Null
    foreach ($dir in 'logs', 'client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi') {
        New-Item -ItemType Directory -Path (Join-Path $prefix $dir) -Force | Out-Null
    }
    Copy-Item -Path (Join-Path $WebRoot 'auth\dist\*') -Destination (Join-Path $siteRoot 'auth') -Recurse -Force
    Copy-Item -Path (Join-Path $WebRoot 'admin\dist\*') -Destination (Join-Path $siteRoot 'admin') -Recurse -Force

    $serverConfig = Get-Content -LiteralPath (Join-Path $RepoRoot 'deploy\nginx\lioniam.conf') -Raw -Encoding UTF8
    $serverConfig = $serverConfig -replace 'listen 443 ssl http2;', "listen $Port;"
    $serverConfig = $serverConfig -replace '(?m)^\s*ssl_certificate\s+.*\r?\n', ''
    $serverConfig = $serverConfig -replace '(?m)^\s*ssl_certificate_key\s+.*\r?\n', ''
    $serverConfig = $serverConfig -replace 'server_name iam\.example\.com;', 'server_name 127.0.0.1;'
    $serverConfig = $serverConfig -replace 'root /srv/lioniam/web;', ("root " + $siteRoot.Replace('\', '/') + ";")
    $serverConfig = $serverConfig -replace '(?m)^\s*include /etc/nginx/proxy_params;\r?\n', ''

    $prefixPath = $prefix.Replace('\', '/')
    $mimePath = (Join-Path (Split-Path $nginx -Parent) 'conf\mime.types').Replace('\', '/')
    $config = Join-Path $tempBase 'nginx.conf'
    @"
worker_processes 1;
error_log $prefixPath/error.log info;
pid $prefixPath/nginx.pid;
events { worker_connections 1024; }
http {
    include $mimePath;
    default_type application/octet-stream;
    access_log $prefixPath/access.log;
    client_body_temp_path $prefixPath/client_body;
    proxy_temp_path $prefixPath/proxy;
    fastcgi_temp_path $prefixPath/fastcgi;
    uwsgi_temp_path $prefixPath/uwsgi;
    scgi_temp_path $prefixPath/scgi;
$serverConfig
}
"@ | Set-Content -LiteralPath $config -Encoding ASCII

    Invoke-Native 'nginx config test' { & $nginx -t -c $config -p $prefix }
    Write-Step "start Nginx on 127.0.0.1:$Port"
    $nginxProcess = Start-Process -FilePath $nginx -ArgumentList @('-c', $config, '-p', $prefix) -WorkingDirectory (Split-Path $nginx -Parent) -WindowStyle Hidden -PassThru

    $base = "http://127.0.0.1:$Port"
    $authResponse = Wait-Http "$base/auth/login"
    $adminResponse = Wait-Http "$base/admin/dashboard"
    Write-Step 'verify static security headers'
    foreach ($entry in @(
        @{ Label = 'auth'; Response = $authResponse },
        @{ Label = 'admin'; Response = $adminResponse }
    )) {
        Assert-Header $entry.Response 'Content-Security-Policy' "frame-ancestors 'none'" $entry.Label
        Assert-Header $entry.Response 'X-Frame-Options' 'DENY' $entry.Label
        Assert-Header $entry.Response 'X-Content-Type-Options' 'nosniff' $entry.Label
        Assert-Header $entry.Response 'Referrer-Policy' 'no-referrer' $entry.Label
        Assert-Header $entry.Response 'Strict-Transport-Security' 'max-age=31536000' $entry.Label
        Assert-Header $entry.Response 'Cache-Control' 'no-cache' $entry.Label
        Write-Host "  $($entry.Label) 安全头/缓存检查通过"
    }

    $asset = Get-ChildItem -LiteralPath (Join-Path $siteRoot 'auth\assets') -Filter '*.js' | Select-Object -First 1
    if (-not $asset) { throw '未找到 auth 构建资源' }
    $assetResponse = Wait-Http "$base/auth/assets/$($asset.Name)"
    Assert-Header $assetResponse 'Cache-Control' 'immutable' 'asset'
    Assert-Header $assetResponse 'Content-Security-Policy' "frame-ancestors 'none'" 'asset'
    Write-Host '  静态资源长缓存检查通过'

    $redirect = & curl.exe -s -o NUL -w '%{http_code} %{redirect_url}' "$base/"
    if ($redirect -notmatch '^302 .*/admin/dashboard$') { throw "/ 重定向不符合预期: $redirect" }
    $fallback = Wait-Http "$base/auth/nonexistent/deep-link"
    if ($fallback.Content -notmatch '<div id="root">') { throw 'SPA history fallback 未返回 auth index.html' }
    Write-Host '  / 重定向与 SPA fallback 检查通过'

    Write-Host ""
    Write-Host "真实 Nginx 网关验证通过。" -ForegroundColor Green
} catch {
    Write-Host ""
    Write-Host "Nginx 网关验证失败: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
} finally {
    if ($nginxProcess) {
        try {
            if (-not $nginxProcess.HasExited) {
                & taskkill /PID $nginxProcess.Id /T /F *> $null
            }
        } catch {
            # Nginx may already have exited.
        }
    } elseif ($nginx -and $config -and $prefix -and (Test-Path $config)) {
        try {
            & $nginx -s quit -c $config -p $prefix *> $null
        } catch {
            # Nginx may already have exited.
        }
    }
    if ($tempBase -and (Test-Path $tempBase)) {
        Remove-Item -LiteralPath $tempBase -Recurse -Force -ErrorAction SilentlyContinue
    }
}

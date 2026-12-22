param(
    [string]$AdminEmail = 'admin@example.com',
    [string]$AdminPassword = 'admin password 12345',
    [string]$AdminDisplayName = 'Platform Admin',
    [switch]$NoBrowser,
    [string]$PgBin = '',
    [string]$Pnpm = '',
    [int]$Port = 55432
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $RepoRoot

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "== $Text ==" -ForegroundColor Cyan
}

function Resolve-PgBin {
    if ($PgBin) {
        if (-not (Test-Path (Join-Path $PgBin 'pg_ctl.exe'))) {
            throw "PgBin 不包含 pg_ctl.exe: $PgBin"
        }
        return (Resolve-Path $PgBin).Path
    }
    if ($env:PG_BIN) {
        if (-not (Test-Path (Join-Path $env:PG_BIN 'pg_ctl.exe'))) {
            throw "PG_BIN 不包含 pg_ctl.exe: $($env:PG_BIN)"
        }
        return (Resolve-Path $env:PG_BIN).Path
    }
    $cmd = Get-Command 'pg_ctl.exe' -ErrorAction SilentlyContinue
    if ($cmd) { return (Split-Path $cmd.Source -Parent) }
    foreach ($version in '18', '17', '16', '15') {
        $candidate = "C:\Program Files\PostgreSQL\$version\bin"
        if (Test-Path (Join-Path $candidate 'pg_ctl.exe')) {
            return $candidate
        }
    }
    throw "找不到 PostgreSQL。请先安装 PostgreSQL 16+，或用 -PgBin 指定 bin 目录，例如: -PgBin 'C:\Program Files\PostgreSQL\18\bin'"
}

function Wait-PgReady([string]$Pg, [int]$Port, [int]$TimeoutSeconds = 60) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        & (Join-Path $Pg 'pg_isready.exe') -h 127.0.0.1 -p $Port -U postgres *> $null
        if ($LASTEXITCODE -eq 0) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Invoke-Checked([string]$Label, [scriptblock]$Command) {
    Write-Step $Label
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE"
    }
}

try {
    $pg = Resolve-PgBin
    $dataDir = Join-Path $RepoRoot '.tmp\dev-pgdata'
    $tmpDir = Join-Path $RepoRoot '.tmp'
    $dbName = 'lioniam_dev'
    $dsn = "postgres://postgres@127.0.0.1:$Port/${dbName}?sslmode=disable"

    if (-not (Test-Path $dataDir)) {
        New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
        Write-Step "init local dev PostgreSQL (port $Port)"
        & (Join-Path $pg 'initdb.exe') -D $dataDir -U postgres -A trust --encoding=UTF8 --locale=C *> $null
        if ($LASTEXITCODE -ne 0) { throw "initdb failed with exit code $LASTEXITCODE" }
    }

    $ready = Wait-PgReady $pg $Port 2
    if (-not $ready) {
        Write-Step "start local dev PostgreSQL (port $Port)"
        $outLog = Join-Path $tmpDir 'dev-pg.out.log'
        $errLog = Join-Path $tmpDir 'dev-pg.err.log'
        New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
        Start-Process -FilePath (Join-Path $pg 'postgres.exe') `
            -ArgumentList @('-D', $dataDir, '-p', "$Port", '-h', '127.0.0.1') `
            -RedirectStandardOutput $outLog -RedirectStandardError $errLog -WindowStyle Hidden | Out-Null
        $ready = Wait-PgReady $pg $Port 60
        if (-not $ready) {
            if (Test-Path $errLog) { Get-Content $errLog -Tail 40 | Write-Host }
            throw "本地开发 PostgreSQL 没有启动成功（端口 $Port）"
        }
    }

    $exists = (@(& (Join-Path $pg 'psql.exe') -h 127.0.0.1 -p $Port -U postgres -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='$dbName'") -join "`n").Trim()
    if ($LASTEXITCODE -ne 0) { throw "查询数据库失败" }
    if ($exists -ne '1') {
        Write-Step "create database $dbName"
        & (Join-Path $pg 'createdb.exe') -h 127.0.0.1 -p $Port -U postgres $dbName
        if ($LASTEXITCODE -ne 0) { throw "createdb failed with exit code $LASTEXITCODE" }
    }

    $env:LIONIAM_DB_DSN = $dsn
    $env:GOPRIVATE = if ($env:GOPRIVATE) { $env:GOPRIVATE } else { 'github.com/darkerjoe/*' }

    Invoke-Checked 'migrate up' {
        go run ./cmd/lioniam-migrate -dsn $dsn -action up -dir ops/migrations/postgres
    }

    $adminExists = (@(& (Join-Path $pg 'psql.exe') -h 127.0.0.1 -p $Port -U postgres -d $dbName -tAc "SELECT 1 FROM platform_admins pa JOIN users u ON u.id = pa.user_id WHERE u.email = '$AdminEmail'") -join "`n").Trim()
    if ($LASTEXITCODE -ne 0) { throw "查询平台管理员失败" }
    if ($adminExists -ne '1') {
        $userExists = (@(& (Join-Path $pg 'psql.exe') -h 127.0.0.1 -p $Port -U postgres -d $dbName -tAc "SELECT 1 FROM users WHERE email = '$AdminEmail'") -join "`n").Trim()
        if ($LASTEXITCODE -ne 0) { throw "查询用户失败" }
        if ($userExists -eq '1') {
            throw "邮箱 $AdminEmail 已存在，但不是平台管理员。请用 -AdminEmail 换一个邮箱，或手工处理该账号。"
        }
        Invoke-Checked 'create platform admin' {
            go run ./cmd/lioniam-admin bootstrap-admin -email $AdminEmail -password $AdminPassword -display-name $AdminDisplayName
        }
    } else {
        Write-Host "平台管理员已存在: $AdminEmail"
    }

    $devUpArgs = @{ Dsn = $dsn; SkipMigrate = $true }
    if ($NoBrowser) { $devUpArgs.NoBrowser = $true }
    if ($Pnpm) { $devUpArgs.Pnpm = $Pnpm }
    & (Join-Path $PSScriptRoot 'dev-up.ps1') @devUpArgs

    Write-Host ""
    Write-Host "管理后台登录地址: http://127.0.0.1:5180/admin/dashboard" -ForegroundColor Green
    Write-Host "登录账号: $AdminEmail"
    Write-Host "登录密码: $AdminPassword"
    Write-Host "本地开发数据库: $dataDir (端口 $Port，使用 trust 认证，无需数据库密码)"
} catch {
    Write-Host ""
    Write-Host "首次启动失败: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

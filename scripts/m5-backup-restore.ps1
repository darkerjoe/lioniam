param(
    [string]$PgBin = ''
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

function Resolve-PgBin {
    if ($PgBin) { return (Resolve-Path $PgBin).Path }
    if ($env:PG_BIN) { return (Resolve-Path $env:PG_BIN).Path }
    $cmd = Get-Command 'pg_ctl.exe' -ErrorAction SilentlyContinue
    if ($cmd) { return (Split-Path $cmd.Source -Parent) }
    foreach ($version in '18', '17', '16', '15') {
        $candidate = "C:\Program Files\PostgreSQL\$version\bin"
        if (Test-Path (Join-Path $candidate 'pg_ctl.exe')) { return $candidate }
    }
    throw "找不到 PostgreSQL。请用 -PgBin 指定 bin 目录。"
}

function Get-FreePort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try { return $listener.LocalEndpoint.Port } finally { $listener.Stop() }
}

try {
    $pg = Resolve-PgBin
    $tempBase = Join-Path $env:TEMP ("lioniam-m5-dr-" + [guid]::NewGuid().ToString('N'))
    $dataDir = Join-Path $tempBase 'pgdata'
    $backupFile = Join-Path $tempBase 'lioniam.dump'
    $keyFile = Join-Path $tempBase 'signing-key.pem'
    $port = Get-FreePort
    $dbName = 'lioniam_drill'
    $dsn = "postgres://postgres@127.0.0.1:$port/${dbName}?sslmode=disable"
    New-Item -ItemType Directory -Path $tempBase -Force | Out-Null

    try {
        Invoke-Checked 'initdb' {
            & (Join-Path $pg 'initdb.exe') -D $dataDir -U postgres -A trust --encoding=UTF8 --locale=C *> $null
        }

        Write-Step "start temporary PostgreSQL (port $port)"
        $outLog = Join-Path $tempBase 'postgres.out.log'
        $errLog = Join-Path $tempBase 'postgres.err.log'
        Start-Process -FilePath (Join-Path $pg 'postgres.exe') `
            -ArgumentList @('-D', $dataDir, '-p', "$port", '-h', '127.0.0.1') `
            -RedirectStandardOutput $outLog -RedirectStandardError $errLog -WindowStyle Hidden | Out-Null
        $ready = $false
        for ($i = 0; $i -lt 60; $i++) {
            & (Join-Path $pg 'pg_isready.exe') -h 127.0.0.1 -p $port -U postgres *> $null
            if ($LASTEXITCODE -eq 0) { $ready = $true; break }
            Start-Sleep -Milliseconds 500
        }
        if (-not $ready) { throw "temporary PostgreSQL did not become ready" }

        Write-Step "create database $dbName"
        & (Join-Path $pg 'createdb.exe') -h 127.0.0.1 -p $port -U postgres $dbName
        if ($LASTEXITCODE -ne 0) { throw "createdb failed with exit code $LASTEXITCODE" }

        $env:LIONIAM_DB_DSN = $dsn
        $env:LIONIAM_ENV = 'development'
        $env:LIONIAM_APP_SECRET_PEPPER = 'm5-drill-pepper'
        $env:LIONIAM_SIGNING_KEY_FILE = $keyFile
        $env:LIONIAM_SIGNING_KEY_KID = 'dr-v1'
        $env:LIONIAM_SIGNING_KEY_ALG = 'RS256'
        $env:GOPRIVATE = if ($env:GOPRIVATE) { $env:GOPRIVATE } else { 'github.com/darkerjoe/*' }

        Invoke-Checked 'migrate up' {
            go run ./cmd/lioniam-migrate -dsn $dsn -action up -dir ops/migrations/postgres
        }
        Invoke-Checked 'generate signing key' {
            go run ./cmd/lioniam-admin gen-key -out $keyFile -alg RS256
        }
        Invoke-Checked 'register signing key' {
            go run ./cmd/lioniam-admin register-signing-key -kid dr-v1 -alg RS256 -file $keyFile
        }
        Invoke-Checked 'activate signing key' {
            go run ./cmd/lioniam-admin activate-signing-key -kid dr-v1
        }
        Invoke-Checked 'seed platform admin' {
            go run ./cmd/lioniam-admin bootstrap-admin -email 'drill-admin@example.com' -password 'drill password 123' -display-name 'DR Admin'
        }
        Invoke-Checked 'seed tenant' {
            go run ./cmd/lioniam-admin create-tenant -name 'DR Tenant' -slug 'dr-tenant'
        }
        Invoke-Checked 'seed iam-admin client' {
            go run ./cmd/lioniam-admin ensure-admin-client
        }

        $backupStart = Get-Date
        Invoke-Checked 'pg_dump' {
            & (Join-Path $pg 'pg_dump.exe') -h 127.0.0.1 -p $port -U postgres -d $dbName -Fc -f $backupFile
        }
        $backupElapsed = (Get-Date) - $backupStart
        if (-not (Test-Path $backupFile)) { throw "backup file was not created" }

        Write-Step 'drop and recreate database'
        & (Join-Path $pg 'psql.exe') -h 127.0.0.1 -p $port -U postgres -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE $dbName" *> $null
        if ($LASTEXITCODE -ne 0) { throw "drop database failed" }
        & (Join-Path $pg 'createdb.exe') -h 127.0.0.1 -p $port -U postgres $dbName
        if ($LASTEXITCODE -ne 0) { throw "recreate database failed" }

        $restoreStart = Get-Date
        Invoke-Checked 'pg_restore' {
            & (Join-Path $pg 'pg_restore.exe') -h 127.0.0.1 -p $port -U postgres -d $dbName --exit-on-error $backupFile
        }
        $restoreElapsed = (Get-Date) - $restoreStart

        function Assert-Sql([string]$Query, [string]$Expected, [string]$Description) {
            $actual = (@(& (Join-Path $pg 'psql.exe') -h 127.0.0.1 -p $port -U postgres -d $dbName -tAc $Query) -join "`n").Trim()
            if ($LASTEXITCODE -ne 0) { throw "verify failed: $Description" }
            if ($actual -ne $Expected) {
                throw "verify failed: $Description (got '$actual', want '$Expected')"
            }
            Write-Host "  $Description = $actual"
        }

        Write-Step 'verify restored data'
        Assert-Sql "SELECT count(*) FROM schema_migrations" "26" "migration count"
        Assert-Sql "SELECT count(*) FROM users WHERE email = 'drill-admin@example.com'" "1" "platform admin"
        Assert-Sql "SELECT count(*) FROM tenants WHERE slug = 'dr-tenant'" "1" "tenant"
        Assert-Sql "SELECT count(*) FROM applications WHERE slug = 'iam-admin'" "1" "iam-admin client"
        Assert-Sql "SELECT count(*) FROM signing_keys WHERE kid = 'dr-v1' AND status = 'active'" "1" "active signing key metadata"
        Assert-Sql "SELECT count(*) > 0 FROM audit_events" "t" "audit events present"

        Write-Host ""
        Write-Host "备份恢复演练通过。" -ForegroundColor Green
        Write-Host ("  pg_dump 耗时: {0:N2}s" -f $backupElapsed.TotalSeconds)
        Write-Host ("  pg_restore 耗时: {0:N2}s" -f $restoreElapsed.TotalSeconds)
        Write-Host "  备份文件: $backupFile（演练结束后删除）"
        Write-Host "  说明: 私钥文件不包含在数据库备份中；生产需单独备份并演练恢复。"
    } finally {
        if (Test-Path (Join-Path $pg 'pg_ctl.exe')) {
            & (Join-Path $pg 'pg_ctl.exe') -D $dataDir stop -m fast -w -t 15 *> $null
        }
        if (Test-Path $tempBase) {
            Remove-Item -LiteralPath $tempBase -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} catch {
    Write-Host ""
    Write-Host "备份恢复演练失败: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

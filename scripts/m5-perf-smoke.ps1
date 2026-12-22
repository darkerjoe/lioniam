param(
    [string]$PgBin = '',
    [int]$Workers = 4,
    [int]$Iterations = 5,
    [int]$SoakSeconds = 10,
    [ValidateSet('all', 'login', 'token', 'runtime', 'soak')]
    [string]$Suite = 'all'
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $RepoRoot

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "== $Text ==" -ForegroundColor Cyan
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
    if ($Workers -lt 1 -or $Iterations -lt 1) {
        throw "Workers 和 Iterations 必须为正数"
    }
    $pg = Resolve-PgBin
    $tempBase = Join-Path $env:TEMP ("lioniam-m5-perf-" + [guid]::NewGuid().ToString('N'))
    $dataDir = Join-Path $tempBase 'pgdata'
    $port = Get-FreePort
    $dbName = 'lioniam_perf'
    $dsn = "postgres://postgres@127.0.0.1:$port/${dbName}?sslmode=disable"
    New-Item -ItemType Directory -Path $tempBase -Force | Out-Null

    try {
        Write-Step 'initdb'
        & (Join-Path $pg 'initdb.exe') -D $dataDir -U postgres -A trust --encoding=UTF8 --locale=C *> $null
        if ($LASTEXITCODE -ne 0) { throw "initdb failed" }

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
        if ($LASTEXITCODE -ne 0) { throw "createdb failed" }

        Write-Step 'migrate up'
        & go run ./cmd/lioniam-migrate -dsn $dsn -action up -dir ops/migrations/postgres
        if ($LASTEXITCODE -ne 0) { throw "migrate failed" }

        $env:LIONIAM_PERF_DB_DSN = $dsn
        $env:LIONIAM_PERF_WORKERS = "$Workers"
        $env:LIONIAM_PERF_ITERATIONS = "$Iterations"
        $env:LIONIAM_PERF_SOAK_SECONDS = "$SoakSeconds"
        $env:GOPRIVATE = if ($env:GOPRIVATE) { $env:GOPRIVATE } else { 'github.com/darkerjoe/*' }

        $pattern = switch ($Suite) {
            'login' { '^TestLoginPerformanceBaseline$' }
            'token' { '^TestTokenIntrospectionPerformanceBaseline$' }
            'runtime' { '^TestRuntimeAuthorizationPerformanceBaseline$' }
            'soak' { '^TestTokenIntrospectionSoakBaseline$' }
            default { '^(TestLoginPerformanceBaseline|TestTokenIntrospectionPerformanceBaseline|TestRuntimeAuthorizationPerformanceBaseline|TestTokenIntrospectionSoakBaseline)$' }
        }
        Write-Step "performance baselines (suite=$Suite workers=$Workers iterations=$Iterations)"
        & go test ./bootstrap -run $pattern -count=1 -v
        if ($LASTEXITCODE -ne 0) { throw "performance baseline failed" }
        Write-Host ""
        Write-Host "性能冒烟基线通过。结果为本机基线，不构成生产容量承诺。" -ForegroundColor Green
    } finally {
        & (Join-Path $pg 'pg_ctl.exe') -D $dataDir stop -m fast -w -t 15 *> $null
        if (Test-Path $tempBase) {
            Remove-Item -LiteralPath $tempBase -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} catch {
    Write-Host ""
    Write-Host "性能基线失败: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

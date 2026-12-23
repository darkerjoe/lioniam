param(
    [switch]$SkipBackend,
    [switch]$SkipIntegration,
    [switch]$SkipSDK,
    [switch]$SkipFrontend,
    [switch]$SkipE2E,
    [switch]$Install,
    [string]$PgBin = '',
    [string]$Pnpm = ''
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $RepoRoot

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "== $Text ==" -ForegroundColor Cyan
}

function Invoke-Native([string]$Label, [scriptblock]$Command) {
    Write-Step $Label
    # PowerShell 5.1 turns native stderr into an error record under
    # ErrorActionPreference=Stop. pnpm/Playwright emit benign warnings there;
    # rely on the native exit code instead of treating stderr as failure.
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
    if ($cmd) {
        return (Split-Path $cmd.Source -Parent)
    }
    foreach ($version in '18', '17', '16', '15') {
        $candidate = "C:\Program Files\PostgreSQL\$version\bin"
        if (Test-Path (Join-Path $candidate 'pg_ctl.exe')) {
            return $candidate
        }
    }
    throw "找不到 PostgreSQL bin 目录。请用 -PgBin 指定，或设置 PG_BIN。例如: -PgBin 'C:\Program Files\PostgreSQL\18\bin'"
}

function Resolve-Pnpm {
    if ($Pnpm) {
        if (-not (Test-Path $Pnpm)) {
            throw "Pnpm 不存在: $Pnpm"
        }
        return (Resolve-Path $Pnpm).Path
    }
    $cmd = Get-Command 'pnpm.cmd' -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    $cmd = Get-Command 'pnpm' -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    $fallback = 'C:\ws-lionui\.tools\pnpm.cmd'
    if (Test-Path $fallback) {
        return $fallback
    }
    throw "找不到 pnpm。请用 -Pnpm 指定，或把 pnpm 加入 PATH。"
}

function Get-FreePort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try {
        return ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    } finally {
        $listener.Stop()
    }
}

function Run-IntegrationTests {
    $pg = Resolve-PgBin
    $tempBase = Join-Path ([System.IO.Path]::GetTempPath()) ("lioniam-verify-" + [guid]::NewGuid().ToString('N'))
    $dataDir = Join-Path $tempBase 'pgdata'
    $port = Get-FreePort
    $dbName = 'lioniam_verify'
    $dsn = "postgres://postgres@127.0.0.1:$port/${dbName}?sslmode=disable"
    New-Item -ItemType Directory -Path $tempBase -Force | Out-Null
    try {
        Write-Step "initdb (port $port)"
        & (Join-Path $pg 'initdb.exe') -D $dataDir -U postgres -A trust --encoding=UTF8 --locale=C *> $null
        if ($LASTEXITCODE -ne 0) { throw "initdb failed with exit code $LASTEXITCODE" }

        Write-Step "start temporary PostgreSQL"
        $outLog = Join-Path $tempBase 'postgres.out.log'
        $errLog = Join-Path $tempBase 'postgres.err.log'
        Start-Process -FilePath (Join-Path $pg 'postgres.exe') `
            -ArgumentList @('-D', $dataDir, '-p', "$port", '-h', '127.0.0.1') `
            -RedirectStandardOutput $outLog -RedirectStandardError $errLog -WindowStyle Hidden | Out-Null
        $ready = $false
        for ($i = 0; $i -lt 60; $i++) {
            & (Join-Path $pg 'pg_isready.exe') -h 127.0.0.1 -p $port -U postgres *> $null
            if ($LASTEXITCODE -eq 0) {
                $ready = $true
                break
            }
            Start-Sleep -Milliseconds 500
        }
        if (-not $ready) {
            if (Test-Path $errLog) { Get-Content $errLog -Tail 40 | Write-Host }
            throw "temporary PostgreSQL did not become ready"
        }

        Write-Step "createdb $dbName"
        & (Join-Path $pg 'createdb.exe') -h 127.0.0.1 -p $port -U postgres $dbName
        if ($LASTEXITCODE -ne 0) { throw "createdb failed with exit code $LASTEXITCODE" }

        $oldDsn = $env:LIONIAM_TEST_DB_DSN
        try {
            $env:LIONIAM_TEST_DB_DSN = $dsn
            Invoke-Native 'migrate up' {
                go run ./cmd/lioniam-migrate -dsn $dsn -action up -dir ops/migrations/postgres
            }
            Invoke-Native 'PostgreSQL integration tests' {
                go test ./bootstrap -run 'TestOAuthIntegrationFlows|TestOAuthRefreshConcurrencyIntegration|TestApplicationRequestAndCatalogIntegration|TestSigningKeyRotationIntegration|TestRuntimeAuthorizationAndGrantsIntegration|TestOutboxWorkerRetryIntegration|TestAccessLogsDoNotLeakSecrets' -v
            }
        } finally {
            if ($null -eq $oldDsn) {
                Remove-Item Env:LIONIAM_TEST_DB_DSN -ErrorAction SilentlyContinue
            } else {
                $env:LIONIAM_TEST_DB_DSN = $oldDsn
            }
        }
    } finally {
        Write-Step "stop and clean temporary PostgreSQL"
        $pidFile = Join-Path $dataDir 'postmaster.pid'
        if (Test-Path $pidFile) {
            & (Join-Path $pg 'pg_ctl.exe') -D $dataDir stop -m fast -w -t 15 *> $null
        }
        if (Test-Path $tempBase) {
            Remove-Item -LiteralPath $tempBase -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

try {
    $env:GOPRIVATE = if ($env:GOPRIVATE) { $env:GOPRIVATE } else { 'github.com/darkerjoe/*' }

    if (-not $SkipBackend) {
        Invoke-Native 'gofmt check' {
            $files = git ls-files '*.go' | Where-Object { $_ } | ForEach-Object { $_ }
            $unformatted = gofmt -l $files
            if ($unformatted) {
                $unformatted | ForEach-Object { Write-Host $_ }
                throw 'gofmt required'
            }
        }
        Invoke-Native 'go test ./...' { go test ./... }
        Invoke-Native 'go test -race ./...' { go test -race ./... }
        Invoke-Native 'go vet ./...' { go vet ./... }
        Invoke-Native 'go build ./...' { go build ./... }
        if (-not $SkipIntegration) {
            Run-IntegrationTests
        }
    }

    if (-not $SkipSDK) {
        Push-Location (Join-Path $RepoRoot 'sdk\go')
        $oldGoWork = $env:GOWORK
        try {
            $env:GOWORK = 'off'
            Invoke-Native 'SDK go vet ./...' { go vet ./... }
            Invoke-Native 'SDK go test -race ./...' { go test -race ./... }
        } finally {
            if ($null -eq $oldGoWork) {
                Remove-Item Env:GOWORK -ErrorAction SilentlyContinue
            } else {
                $env:GOWORK = $oldGoWork
            }
            Pop-Location
        }
    }

    if (-not $SkipFrontend) {
        $pnpm = Resolve-Pnpm
        Push-Location (Join-Path $RepoRoot 'web')
        try {
            $needsInstall = $Install -or -not (Test-Path 'node_modules') -or -not (Test-Path 'admin\node_modules')
            if ($needsInstall) {
                Invoke-Native 'frontend install' { & $pnpm install --frozen-lockfile }
            }
            Invoke-Native 'frontend lint' { & $pnpm lint }
            Invoke-Native 'frontend typecheck' { & $pnpm -r typecheck }
            Invoke-Native 'frontend build' { & $pnpm -r build }
            if (-not $SkipE2E) {
                Invoke-Native 'frontend E2E' { & $pnpm test:e2e }
            }
        } finally {
            Pop-Location
        }
    }

    Write-Host ""
    Write-Host "验证通过。" -ForegroundColor Green
    exit 0
} catch {
    Write-Host ""
    Write-Host "验证失败: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

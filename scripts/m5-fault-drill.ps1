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

function Get-HttpStatus([string]$Url, [int]$TimeoutSeconds = 10) {
    $code = & curl.exe -s -o NUL -w '%{http_code}' --max-time $TimeoutSeconds $Url 2>$null
    if ($LASTEXITCODE -ne 0) { return 0 }
    return [int]$code
}

function Wait-HttpStatus([string]$Url, [int]$Expected, [int]$TimeoutSeconds = 30) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ((Get-HttpStatus $Url 5) -eq $Expected) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Start-Postgres([string]$Pg, [string]$DataDir, [int]$Port, [string]$TempBase) {
    $outLog = Join-Path $TempBase "postgres-$Port.out.log"
    $errLog = Join-Path $TempBase "postgres-$Port.err.log"
    Start-Process -FilePath (Join-Path $Pg 'postgres.exe') `
        -ArgumentList @('-D', $DataDir, '-p', "$Port", '-h', '127.0.0.1') `
        -RedirectStandardOutput $outLog -RedirectStandardError $errLog -WindowStyle Hidden | Out-Null
    $ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        & (Join-Path $Pg 'pg_isready.exe') -h 127.0.0.1 -p $Port -U postgres *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $ready) { throw "PostgreSQL did not become ready on port $Port" }
}

function Stop-Postgres([string]$Pg, [string]$DataDir) {
    & (Join-Path $Pg 'pg_ctl.exe') -D $DataDir stop -m fast -w -t 15 *> $null
    if ($LASTEXITCODE -ne 0) { throw "PostgreSQL stop failed" }
}

function New-AuthSession([string]$BaseUrl) {
    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $response = Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/v1/auth/session" -WebSession $session -TimeoutSec 10
    $data = ($response.Content | ConvertFrom-Json).data
    return @{ Session = $session; Csrf = $data.csrf_token }
}

function Invoke-Login([string]$BaseUrl, [hashtable]$Auth, [string]$Email, [string]$Password) {
    $body = @{ identifier = $Email; password = $Password } | ConvertTo-Json
    $headers = @{ 'X-CSRF-Token' = $Auth.Csrf; 'Origin' = $BaseUrl }
    $response = Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$BaseUrl/v1/auth/login" `
        -ContentType 'application/json' -Body $body -Headers $headers -WebSession $Auth.Session -TimeoutSec 10
    return $response
}

try {
    $pg = Resolve-PgBin
    $tempBase = Join-Path $env:TEMP ("lioniam-m5-fault-" + [guid]::NewGuid().ToString('N'))
    $dataDir = Join-Path $tempBase 'pgdata'
    $keyFile = Join-Path $tempBase 'signing-key.pem'
    $backendExe = Join-Path $tempBase 'lioniam.exe'
    $dbPort = Get-FreePort
    $backendPort = Get-FreePort
    $dbName = 'lioniam_fault'
    $baseUrl = "http://127.0.0.1:$backendPort"
    $dsn = "postgres://postgres@127.0.0.1:$dbPort/${dbName}?sslmode=disable"
    $backend = $null
    $pgStarted = $false
    New-Item -ItemType Directory -Path $tempBase -Force | Out-Null

    try {
        Write-Step 'initdb'
        & (Join-Path $pg 'initdb.exe') -D $dataDir -U postgres -A trust --encoding=UTF8 --locale=C *> $null
        if ($LASTEXITCODE -ne 0) { throw "initdb failed" }

        Write-Step "start PostgreSQL (port $dbPort)"
        Start-Postgres $pg $dataDir $dbPort $tempBase
        $pgStarted = $true

        Write-Step "create database $dbName"
        & (Join-Path $pg 'createdb.exe') -h 127.0.0.1 -p $dbPort -U postgres $dbName
        if ($LASTEXITCODE -ne 0) { throw "createdb failed" }

        $env:LIONIAM_DB_DSN = $dsn
        $env:LIONIAM_ENV = 'development'
        $env:LIONIAM_APP_SECRET_PEPPER = 'm5-fault-pepper'
        $env:LIONIAM_EMAIL_PAYLOAD_KEY = 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY='
        $env:LIONIAM_SIGNING_KEY_FILE = $keyFile
        $env:LIONIAM_SIGNING_KEY_KID = 'fault-v1'
        $env:LIONIAM_SIGNING_KEY_ALG = 'RS256'
        $env:GOPRIVATE = if ($env:GOPRIVATE) { $env:GOPRIVATE } else { 'github.com/darkerjoe/*' }

        Write-Step 'migrate up'
        & go run ./cmd/lioniam-migrate -dsn $dsn -action up -dir ops/migrations/postgres
        if ($LASTEXITCODE -ne 0) { throw "migrate failed" }

        Write-Step 'generate signing key'
        & go run ./cmd/lioniam-admin gen-key -out $keyFile -alg RS256
        if ($LASTEXITCODE -ne 0) { throw "gen-key failed" }

        Write-Step 'seed platform admin'
        & go run ./cmd/lioniam-admin bootstrap-admin -email 'fault-admin@example.com' -password 'fault password 123' -display-name 'Fault Admin'
        if ($LASTEXITCODE -ne 0) { throw "bootstrap-admin failed" }

        Write-Step 'build backend binary'
        & go build -o $backendExe ./cmd/lioniam
        if ($LASTEXITCODE -ne 0) { throw "build backend failed" }

        $env:LIONIAM_HTTP_ADDR = "127.0.0.1:$backendPort"
        $env:LIONIAM_PUBLIC_URL = $baseUrl
        $env:LIONIAM_AUTH_UI_BASE_URL = 'http://127.0.0.1:5182/auth'
        $env:LIONIAM_COOKIE_SECURE = 'false'
        $env:LIONIAM_LOG_LEVEL = 'error'
        $env:LIONIAM_LOG_FORMAT = 'text'

        Write-Step 'start backend'
        $outLog = Join-Path $tempBase 'backend.out.log'
        $errLog = Join-Path $tempBase 'backend.err.log'
        $backend = Start-Process -FilePath $backendExe -RedirectStandardOutput $outLog -RedirectStandardError $errLog -WindowStyle Hidden -PassThru
        if (-not (Wait-HttpStatus "$baseUrl/healthz" 200 30)) {
            if (Test-Path $errLog) { Get-Content $errLog -Tail 40 | Write-Host }
            throw "backend did not become healthy"
        }
        if ((Get-HttpStatus "$baseUrl/readyz") -ne 200) { throw "backend was not ready before fault injection" }

        Write-Step 'inject database outage'
        Stop-Postgres $pg $dataDir
        $pgStarted = $false

        $health = Get-HttpStatus "$baseUrl/healthz"
        $notReady = Get-HttpStatus "$baseUrl/readyz"
        if ($health -ne 200) { throw "/healthz should stay 200 during database outage, got $health" }
        if ($notReady -ne 503) { throw "/readyz should return 503 during database outage, got $notReady" }
        Write-Host "  /healthz=$health /readyz=$notReady"

        $auth = New-AuthSession $baseUrl
        $loginStatus = 0
        $loginSucceeded = $false
        try {
            Invoke-Login $baseUrl $auth 'fault-admin@example.com' 'fault password 123' | Out-Null
            $loginStatus = 200
            $loginSucceeded = $true
        } catch {
            if ($_.Exception.Response) { $loginStatus = [int]$_.Exception.Response.StatusCode }
            $loginSucceeded = $false
        }
        if ($loginStatus -eq 200) { throw "login unexpectedly succeeded during database outage" }
        $sessionCookies = @($auth.Session.Cookies.GetCookies([Uri]$baseUrl) | Where-Object { $_.Name -eq 'lioniam_session' })
        if ($sessionCookies.Count -gt 0) { throw "login set a session cookie during database outage" }
        Write-Host "  login status=$loginStatus, no session cookie (fail-closed)"

        Write-Step 'restore database'
        Start-Postgres $pg $dataDir $dbPort $tempBase
        $pgStarted = $true
        if (-not (Wait-HttpStatus "$baseUrl/readyz" 200 30)) {
            throw "backend did not return ready after database recovery"
        }

        $recoveryAuth = New-AuthSession $baseUrl
        $recoveryResponse = Invoke-Login $baseUrl $recoveryAuth 'fault-admin@example.com' 'fault password 123'
        $recoveryCookies = @($recoveryAuth.Session.Cookies.GetCookies([Uri]$baseUrl) | Where-Object { $_.Name -eq 'lioniam_session' })
        if ($recoveryResponse.StatusCode -ne 200 -or $recoveryCookies.Count -eq 0) {
            throw "login did not recover after database restart"
        }
        Write-Host "  login status=200, session cookie issued (recovered)" -ForegroundColor Green

        Write-Host ""
        Write-Host "数据库故障注入演练通过。" -ForegroundColor Green
    } finally {
        if ($backend -and -not $backend.HasExited) {
            Stop-Process -Id $backend.Id -Force -ErrorAction SilentlyContinue
        }
        if ($pgStarted) {
            & (Join-Path $pg 'pg_ctl.exe') -D $dataDir stop -m fast -w -t 15 *> $null
        }
        if (Test-Path $tempBase) {
            Remove-Item -LiteralPath $tempBase -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} catch {
    Write-Host ""
    Write-Host "故障注入演练失败: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

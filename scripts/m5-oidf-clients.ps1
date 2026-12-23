param(
    [string]$Alias = 'lioniam-local',
    [string]$IssuerUrl = 'https://host.docker.internal:9443',
    [string]$RedirectUri = '',
    [string]$Dsn = '',
    [string]$ClientsFile = '',
    [string]$SigningKeyFile = ''
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $RepoRoot

if (-not $Dsn) {
    $Dsn = $env:LIONIAM_DB_DSN
}
if (-not $Dsn) {
    throw 'LIONIAM_DB_DSN is required (or pass -Dsn)'
}
if (-not $RedirectUri) {
    $RedirectUri = "https://localhost.emobix.co.uk:8443/test/a/$Alias/callback"
}
if (-not $ClientsFile) {
    $ClientsFile = Join-Path $RepoRoot ".tmp\oidf\clients-$Alias.json"
}
if (-not $SigningKeyFile) {
    $SigningKeyFile = Join-Path $RepoRoot '.tmp\dev-signing-key.pem'
}
if (-not (Test-Path $SigningKeyFile)) {
    throw "signing key not found: $SigningKeyFile (run first-login.bat first)"
}

$env:LIONIAM_DB_DSN = $Dsn
$env:LIONIAM_ENV = 'development'
$env:LIONIAM_APP_SECRET_PEPPER = 'lioniam-local-dev-pepper'
$env:LIONIAM_EMAIL_PAYLOAD_KEY = 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY='
$env:LIONIAM_SIGNING_KEY_PROVIDER = 'file'
$env:LIONIAM_SIGNING_KEY_FILE = (Resolve-Path $SigningKeyFile).Path

function New-OidfClient {
    param([string]$Kind, [string]$AuthMethod)
    $suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $safeAlias = ($Alias.ToLowerInvariant() -replace '[^a-z0-9-]', '-')
    $slug = "oidf-$safeAlias-$Kind-$suffix"
    $name = "OIDF $Alias $Kind"
    $output = & go run ./cmd/lioniam-admin create-app `
        -name $name -slug $slug -client-type confidential -auth-method $AuthMethod `
        -require-pkce=false -grant-types 'authorization_code,refresh_token' `
        -scopes 'openid,profile,email,offline_access' -redirect-uris $RedirectUri 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "create-app failed for $Kind"
    }
    $clientID = [regex]::Match($output, 'client_id=([0-9a-f-]+)').Groups[1].Value
    $secret = [regex]::Match($output, 'client_secret=([^\r\n]+)').Groups[1].Value
    if (-not $clientID -or -not $secret) {
        throw "could not parse create-app output for $Kind"
    }
    return [pscustomobject]@{ client_id = $clientID; client_secret = $secret; scope = 'openid profile email' }
}

$basic1 = New-OidfClient -Kind 'basic1' -AuthMethod 'client_secret_basic'
$basic2 = New-OidfClient -Kind 'basic2' -AuthMethod 'client_secret_basic'
$post = New-OidfClient -Kind 'post' -AuthMethod 'client_secret_post'

$config = [ordered]@{
    alias = $Alias
    description = "LionIAM OIDF Basic OP ($Alias)"
    server = @{ discoveryUrl = $IssuerUrl.TrimEnd('/') + '/.well-known/openid-configuration' }
    client = $basic1
    client2 = $basic2
    client_secret_post = $post
}

$dir = Split-Path -Parent $ClientsFile
if (-not (Test-Path $dir)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}
[System.IO.File]::WriteAllText($ClientsFile, ($config | ConvertTo-Json -Depth 6), [System.Text.UTF8Encoding]::new($false))
Write-Host "OIDF static client configuration written: $ClientsFile"
Write-Host "alias=$Alias redirect_uri=$RedirectUri"
Write-Host "client_id basic1=$($basic1.client_id) basic2=$($basic2.client_id) post=$($post.client_id)"
Write-Host "Secrets are stored only in the gitignored clients file; do not commit them."

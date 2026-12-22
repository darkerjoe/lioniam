param([string]$PgBin = '')

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$dataDir = Join-Path $RepoRoot '.tmp\dev-pgdata'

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

if (-not (Test-Path $dataDir)) {
    Write-Host "本地开发数据库不存在：$dataDir"
    exit 0
}

$pg = Resolve-PgBin
& (Join-Path $pg 'pg_ctl.exe') -D $dataDir stop -m fast -w -t 15
if ($LASTEXITCODE -ne 0) {
    Write-Host "数据库可能已经停止。" -ForegroundColor Yellow
} else {
    Write-Host "本地开发数据库已停止。" -ForegroundColor Green
}

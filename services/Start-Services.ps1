# Starts only the optional multi-user service. The desktop proxy runs separately.
[CmdletBinding()]
param([ValidateRange(1,8)][int]$Workers=2)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$node = (Get-Command node.exe).Source
if ([int](& $node -p 'process.versions.node.split(".")[0]') -lt 24) { throw 'Node.js 24 or later required.' }
Get-Command docker.exe -ErrorAction Stop | Out-Null
$homeDir=Join-Path $env:LOCALAPPDATA 'PairedAppProxy\services'
New-Item -ItemType Directory -Path $homeDir -Force | Out-Null
$settings=Join-Path $homeDir 'deployment.env'
if (-not (Test-Path -LiteralPath $settings)) {
    $keys = @('POSTGRES_PASSWORD','REDIS_PASSWORD','GRAFANA_PASSWORD','PAIRED_DATA_KEY')
    $values = foreach ($key in $keys) {
        $secret = & $node -p "require('node:crypto').randomBytes(32).toString('hex')"
        if ($secret -notmatch '^[0-9a-f]{64}$') { throw 'Secret generation failed' }
        "$key=$secret"
    }
    $values | Out-File -FilePath $settings -Encoding ascii -NoClobber
}
foreach ($line in (Get-Content -LiteralPath $settings)) {
    if ($line -notmatch '^(POSTGRES_PASSWORD|REDIS_PASSWORD|GRAFANA_PASSWORD|PAIRED_DATA_KEY)=([a-f0-9]{64})$') {
        throw 'Invalid settings file.'
    }
    [Environment]::SetEnvironmentVariable($Matches[1],$Matches[2],'Process')
}
$env:DATABASE_URL = "postgres://paired:$($env:POSTGRES_PASSWORD)@127.0.0.1:55432/paired"
$env:REDIS_URL = "redis://:$($env:REDIS_PASSWORD)@127.0.0.1:56379"
$env:PAIRED_STORAGE=Join-Path $homeDir 'files'
$env:PAIRED_PUSH='1'
docker.exe compose --env-file $settings up -d --wait
if ($LASTEXITCODE) { throw 'Infrastructure startup failed.' }
if (-not (Test-Path -LiteralPath 'node_modules\pg\package.json')) {
    npm.cmd ci --ignore-scripts --omit=dev --no-audit --no-fund
    if ($LASTEXITCODE) { throw 'Service dependencies unavailable.' }
}
& $node admin.mjs migrate
if ($LASTEXITCODE) {throw 'Migration failed.'}
Write-Output "Provision accounts in a second terminal with services\Account.ps1. Dashboard http://127.0.0.1:18771"
$children=@{}
try {
    while ($true) {
        for ($i=0; $i -le $Workers; $i++) {
            if (-not $children.ContainsKey($i) -or $children[$i].HasExited) {
                $file=if ($i -eq 0) {'server.mjs'} else {'worker.mjs'}
                $children[$i]=Start-Process -FilePath $node -ArgumentList $file -WorkingDirectory $PSScriptRoot -PassThru -WindowStyle Hidden -RedirectStandardError (Join-Path $homeDir "service-$i.log")
            }
        }
        Start-Sleep -Seconds 10
    }
} finally {
    foreach ($child in $children.Values) {
        if (-not $child.HasExited) { $child.Kill() }
        $child.Dispose()
    }
}

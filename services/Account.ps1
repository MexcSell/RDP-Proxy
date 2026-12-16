[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidateSet('add','add-admin','disable','rotate','limit')][string]$Action,
 [Parameter(Mandatory)][ValidatePattern('^[a-z0-9_-]{1,48}$')][string]$Name,
 [string]$Domains,
 [ValidateRange(65536,1000000000)][int]$Rate=10485760
)
$ErrorActionPreference='Stop'
$settings=Join-Path $env:LOCALAPPDATA 'PairedAppProxy\services\deployment.env'
$values=Get-Content -Raw -LiteralPath $settings | ConvertFrom-StringData
$env:DATABASE_URL = "postgres://paired:$($values.POSTGRES_PASSWORD)@127.0.0.1:55432/paired"
$env:PAIRED_DATA_KEY=$values.PAIRED_DATA_KEY
$env:REDIS_URL="redis://:$($values.REDIS_PASSWORD)@127.0.0.1:56379"
$env:PAIRED_STORAGE=Join-Path $env:LOCALAPPDATA 'PairedAppProxy\services\files'
$admin=Join-Path $PSScriptRoot 'admin.mjs'
if ($Action -eq 'limit') { node.exe $admin $Action $Name $Rate }
elseif ($Action -like 'add*') {
    if (-not $Domains) { throw 'Supply an exact domain list.' }
    node.exe $admin $Action $Name $Domains $Rate
} else {node.exe $admin $Action $Name}
if ($LASTEXITCODE) {throw 'Account operation failed.'}

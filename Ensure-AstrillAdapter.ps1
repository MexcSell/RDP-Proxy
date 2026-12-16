# Run explicitly as Administrator. Only provisions a missing device using the
# installed Astrill utility. Leaves session, address, DNS and routes to Astrill.
[CmdletBinding()]
param([switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
$tool = 'C:\Program Files (x86)\Astrill\tapctl.exe'
$aliasName = 'Astrill VPN'
$sign = Get-AuthenticodeSignature -LiteralPath $tool
if ($sign.Status -ne 'Valid' -or $sign.SignerCertificate.Subject -notmatch '^CN=Astrill Systems Corp\.,') {
    throw 'Cannot verify the Astrill adapter utility.'
}
$guard = New-Object System.Threading.Mutex($false, 'Global\PairedAppProxy_Astrill_CreateOnly')
if (-not $guard.WaitOne(0)) { throw 'Another provisioning check is in progress.' }
try {
    $all = @(Get-NetAdapter -IncludeHidden)
    $existing = @($all | Where-Object { $_.Name -eq $aliasName -or $_.InterfaceDescription -match 'Astrill' })
    if ($existing.Count) {
        $existing | Format-Table Name, InterfaceDescription, Status, InterfaceGuid
        return
    }
    $known = @(Get-PnpDevice -Class Net)
    if (-not $all.Count -or -not $known.Count) { throw 'An adapter inventory is required.' }
    $foreign = @($known | Where-Object {
        $_.FriendlyName -match 'Astrill|Wintun' -or
        ($_.InstanceId -match '^ROOT\\NET\\' -and ($_.HardwareID -match 'wintun|astundrv'))
    })
    if ($foreign.Count) { throw 'An existing or hidden VPN device needs identification. No device created.' }
    foreach ($driver in @('astundrv','wintun')) {
        $rows = @(& $tool list --hwid $driver)
        if ($LASTEXITCODE -ne 0) { throw 'Cannot verify the installed VPN devices.' }
        foreach ($row in $rows) {
            if ($row.Trim() -and $row -notmatch '^\{[0-9a-f-]+\}\s+PairedAppProxy$') {
                throw 'An existing VPN device is already registered. No device created.'
            }
        }
    }
    if ($CheckOnly) { Write-Output 'Astrill VPN is missing.'; return }
    if (Get-Process -Name astrill,aswgvpnc,asovpnc -ErrorAction SilentlyContinue) {
        throw 'Astrill is managing its devices. No device created.'
    }
    if (-not (Test-Path -LiteralPath 'C:\Windows\System32\drivers\wintun.sys')) {
        throw 'The previously installed Wintun driver is unavailable.'
    }
    $guid = & $tool create --hwid wintun --name $aliasName
    if ($LASTEXITCODE -ne 0) { throw 'Creation did not complete. Check the inventory before any further action.' }
    Write-Output "Created device $guid"
    $after = @(Get-NetAdapter -IncludeHidden)
    $created = @($after | Where-Object Name -eq $aliasName)
    if ($created.Count -ne 1 -or ([guid]$created[0].InterfaceGuid -ne [guid]$guid)) {
        throw 'Device registration is pending or unconfirmed. No further action taken.'
    }
    $created | Format-Table Name, InterfaceDescription, Status, InterfaceGuid
    $missing = @($all | Where-Object { $_.InterfaceGuid -notin $after.InterfaceGuid })
    if ($missing.Count) { throw 'An earlier interface is no longer listed. No further action taken.' }
} finally {
    $guard.ReleaseMutex()
    $guard.Dispose()
}

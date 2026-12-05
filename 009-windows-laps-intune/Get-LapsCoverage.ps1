<#
.SYNOPSIS
    Read-only report: which Windows devices have a Windows LAPS password backed up in Microsoft Entra ID.

.DESCRIPTION
    Compares every Microsoft Entra joined and hybrid joined Windows device with the LAPS backups stored in
    Entra ID and sorts each device into one of three buckets:
      - BackedUp: a backup newer than -StaleDays
      - Stale:    a backup older than -StaleDays (often an offline laptop or a conflicting policy)
      - Missing:  no backup at all (not in a LAPS policy group, LAPS off in Entra ID, or an old Windows build)

    It never reads a password: it uses the backup details only (DeviceLocalCredential.ReadBasic.All).
    Changes nothing in the tenant. It writes one CSV file, which -WhatIf previews instead of writing.

    Notes:
      - Entra registered (workplace joined) devices are not supported by Windows LAPS, so they are skipped.
      - Hybrid joined devices can back up to Active Directory instead of Entra ID. If yours do, "Missing" is expected.
      - A device that is disabled in Entra ID cannot rotate or back up its password until it is enabled.

    Needs a role that can read device details and LAPS metadata, for example Cloud Device Administrator,
    Helpdesk Administrator, Security Reader or Global Reader. Works with Microsoft Entra ID Free.

    From the One Admin Army video "Windows LAPS in Intune: Kill the Shared Admin Password".

.PARAMETER StaleDays
    A backup older than this many days counts as stale. Default 45 (the LAPS default rotation is 30 days).

.PARAMETER OutputPath
    Where to write the CSV. Default: LapsCoverage-<date>.csv in the current folder.

.EXAMPLE
    .\Get-LapsCoverage.ps1

.EXAMPLE
    .\Get-LapsCoverage.ps1 -StaleDays 14 -OutputPath .\laps.csv
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateRange(1, 365)]
    [int]$StaleDays = 45,

    [string]$OutputPath = (Join-Path (Get-Location) ('LapsCoverage-{0:yyyy-MM-dd}.csv' -f (Get-Date)))
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Verbose 'Installing Microsoft.Graph.Authentication for the current user'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

Connect-MgGraph -Scopes 'Device.Read.All', 'DeviceLocalCredential.ReadBasic.All' -NoWelcome

# Optional headers that label these reads in Microsoft's logs
$lapsHeaders = @{ 'ocp-client-name' = 'Get-LapsCoverage.ps1'; 'ocp-client-version' = '1.0' }

function Get-GraphAll {
    param([Parameter(Mandatory)][string]$Uri, [hashtable]$Headers = @{})
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -Headers $Headers -OutputType PSObject
        foreach ($item in @($page.value)) { if ($item) { $items.Add($item) } }
        $Uri = $page.'@odata.nextLink'
    }
    $items
}

$now = (Get-Date).ToUniversalTime()

Write-Output 'Reading devices...'
$select = 'id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,accountEnabled,approximateLastSignInDateTime'
$devices = @(Get-GraphAll -Uri "v1.0/devices?`$select=$select&`$top=999")
# AzureAd = Entra joined, ServerAd = hybrid joined. Workplace (registered) devices are not supported by LAPS.
$windows = @($devices | Where-Object { "$($_.operatingSystem)" -like 'Windows*' -and $_.trustType -in @('AzureAd', 'ServerAd') })

Write-Output ''
Write-Output ("Windows devices checked:  {0}" -f $windows.Count)
if ($windows.Count -eq 0) {
    Write-Output 'No Entra joined or hybrid joined Windows devices found. Nothing to check.'
    return
}

Write-Output 'Reading LAPS backup details (no passwords)...'
$backups = @(Get-GraphAll -Uri 'v1.0/directory/deviceLocalCredentials' -Headers $lapsHeaders)
$byId = @{}
$byName = @{}
foreach ($b in $backups) {
    if ($b.id) { $byId["$($b.id)".ToLowerInvariant()] = $b }
    if ($b.deviceName) { $byName["$($b.deviceName)".ToLowerInvariant()] = $b }
}

$rows = foreach ($d in $windows) {
    $backup = $null
    if ($d.deviceId) { $backup = $byId["$($d.deviceId)".ToLowerInvariant()] }
    if (-not $backup -and $d.displayName) { $backup = $byName["$($d.displayName)".ToLowerInvariant()] }

    $lastBackup = $null
    $nextRotation = $null
    if ($backup -and $backup.lastBackupDateTime) { $lastBackup = ([datetime]$backup.lastBackupDateTime).ToUniversalTime() }
    if ($backup -and $backup.refreshDateTime) { $nextRotation = ([datetime]$backup.refreshDateTime).ToUniversalTime() }

    $status = if (-not $backup) { 'Missing' }
    elseif (-not $lastBackup -or ($now - $lastBackup).TotalDays -gt $StaleDays) { 'Stale' }
    else { 'BackedUp' }

    $notes = [System.Collections.Generic.List[string]]::new()
    if ($d.accountEnabled -eq $false) { $notes.Add('Device disabled in Entra ID: LAPS cannot rotate or back up') }
    if ($status -eq 'Missing' -and $d.trustType -eq 'ServerAd') { $notes.Add('Hybrid joined: may back up to Active Directory instead') }
    if ($d.approximateLastSignInDateTime) {
        $idle = [int]($now - ([datetime]$d.approximateLastSignInDateTime).ToUniversalTime()).TotalDays
        if ($idle -gt $StaleDays) { $notes.Add("No sign-in for $idle days") }
    }

    [pscustomobject]@{
        Device         = $d.displayName
        Status         = $status
        JoinType       = if ($d.trustType -eq 'AzureAd') { 'Entra joined' } else { 'Hybrid joined' }
        OSVersion      = $d.operatingSystemVersion
        LastBackupUtc  = if ($lastBackup) { $lastBackup.ToString('yyyy-MM-dd HH:mm') } else { '' }
        NextRotateUtc  = if ($nextRotation) { $nextRotation.ToString('yyyy-MM-dd HH:mm') } else { '' }
        DeviceEnabled  = $d.accountEnabled
        Notes          = $notes -join '; '
    }
}
$rows = @($rows | Sort-Object Status, Device)

$count = @{}
foreach ($s in 'BackedUp', 'Stale', 'Missing') { $count[$s] = @($rows | Where-Object { $_.Status -eq $s }).Count }

Write-Output ''
Write-Output ("Backed up:                {0}" -f $count['BackedUp'])
Write-Output ("Stale (over {0} days):     {1}" -f $StaleDays, $count['Stale'])
Write-Output ("Missing:                  {0}" -f $count['Missing'])

$problems = @($rows | Where-Object { $_.Status -ne 'BackedUp' })
if ($problems.Count -gt 0) {
    Write-Output ''
    Write-Output 'Devices to fix (first 15):'
    $problems | Select-Object -First 15 Device, Status, JoinType, LastBackupUtc, Notes | Format-Table -AutoSize | Out-String -Width 160 | Write-Output
}

$rows | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding utf8
if (-not $WhatIfPreference) { Write-Output "Full report: $OutputPath" }

Write-Output ''
if ($count['Missing'] -gt 0 -or $count['Stale'] -gt 0) {
    Write-Output 'Next: check the device groups your LAPS policy targets, and that LAPS is enabled in Entra ID device settings.'
}
else {
    Write-Output 'Every Windows device has a current LAPS backup. Run this weekly.'
}

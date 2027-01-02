<#
.SYNOPSIS
    Lists your Windows devices and says which ones can take hotpatches, and what is stopping the rest.

.DESCRIPTION
    Read-only. For each Windows device in Intune it shows the Windows build, processor type and
    virtualization-based security (VBS) status, then one verdict:

      Ready          Build, processor and VBS all look right
      VBS is off     Turn on VBS, then restart once
      Restart first  VBS is set but waiting for a restart
      Too old        Older than Windows 11 24H2 (build 26100)
      Arm, see CHPE  Arm devices must turn off CHPE first (DisableCHPE policy, or HotPatchRestrictions=1)
      Unknown        Intune has not reported the VBS status yet. Check on the device.

    It also lists the Windows quality update policies and whether each one allows hotpatch.

    What it cannot see: whether the device already has the latest baseline update. A device that missed
    the January, April, July or October baseline still restarts once to catch up.

    The script uses the Graph beta endpoint, because version 1.0 does not offer hotpatch policies.
    Microsoft can change beta endpoints without notice.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft Intune Plan 1 and a license with hotpatch rights, such as Microsoft 365 Business Premium.
    Role: Intune Administrator, or a read-only Intune role.
    From the One Admin Army video "Hotpatch in Intune: Patch Windows Without Reboots".

.PARAMETER CsvPath
    Also save the device list to this CSV file.

.EXAMPLE
    .\Get-HotpatchReadiness.ps1
    .\Get-HotpatchReadiness.ps1 -CsvPath .\hotpatch-readiness.csv
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$CsvPath
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Host 'Installing Microsoft.Graph.Authentication...'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication
Connect-MgGraph -NoWelcome -Scopes @('DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All')

function Get-AllPages {
    param([string]$Uri)
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HashTable
        foreach ($i in @($page['value'])) { if ($i) { $items.Add($i) } }
        $Uri = $page['@odata.nextLink']
    }
    return $items
}

# 1. Policies that decide hotpatch
$policies = @(Get-AllPages -Uri 'beta/deviceManagement/windowsQualityUpdatePolicies')
Write-Output "Quality update policies: $($policies.Count)"
foreach ($p in $policies) {
    $targets = @(Get-AllPages -Uri "beta/deviceManagement/windowsQualityUpdatePolicies/$($p['id'])/assignments").Count
    $allow = if ($p['hotpatchEnabled']) { 'Allow' } else { 'Block' }
    Write-Output ('  {0,-28} hotpatch: {1}, {2} assignment(s)' -f $p['displayName'], $allow, $targets)
}

# 2. Devices. The VBS status only comes back when each device is read on its own.
$devices = @(Get-AllPages -Uri 'beta/deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,osVersion' |
        Where-Object { "$($_['operatingSystem'])" -like 'Windows*' })
$rows = @(foreach ($d in $devices) {
        $full = Invoke-MgGraphRequest -Method GET -OutputType HashTable `
            -Uri "beta/deviceManagement/managedDevices/$($d['id'])?`$select=id,processorArchitecture,hardwareInformation"
        $cpu = "$($full['processorArchitecture'])"
        $vbs = if ($full['hardwareInformation']) { "$($full['hardwareInformation']['deviceGuardVirtualizationBasedSecurityState'])" }
        $version = "$($d['osVersion'])" -as [version]
        $verdict = if (-not $version) { 'Unknown' }
        elseif ($version.Build -lt 26100) { 'Too old' }
        elseif ($cpu -like 'arm*') { 'Arm, see CHPE' }
        elseif ($vbs -eq 'running') { 'Ready' }
        elseif ($vbs -eq 'rebootRequired') { 'Restart first' }
        elseif (-not $vbs -or $vbs -eq 'other') { 'Unknown' }
        else { 'VBS is off' }
        [pscustomobject]@{
            Device  = $d['deviceName']
            Build   = if ($version) { "$($version.Build).$($version.Revision)" } else { '-' }
            Cpu     = if ($cpu) { $cpu } else { '-' }
            Vbs     = if ($vbs) { $vbs } else { 'not reported' }
            Verdict = $verdict
        }
    })

if ($rows.Count -eq 0) {
    Write-Output 'No Windows devices are enrolled in Intune yet.'
}
else {
    Write-Output ('{0,-15} {1,-12} {2,-6} {3,-15} {4}' -f 'Device', 'Build', 'CPU', 'VBS', 'Verdict')
    foreach ($r in ($rows | Sort-Object Verdict, Device)) {
        Write-Output ('{0,-15} {1,-12} {2,-6} {3,-15} {4}' -f $r.Device, $r.Build, $r.Cpu, $r.Vbs, $r.Verdict)
    }
    $ready = @($rows | Where-Object { $_.Verdict -eq 'Ready' }).Count
    Write-Output "$($rows.Count) Windows devices: $ready ready, $($rows.Count - $ready) to fix. Nothing was changed."
}
if ($CsvPath -and $rows.Count -and $PSCmdlet.ShouldProcess($CsvPath, 'Save the device list')) {
    $rows | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding utf8
    Write-Output "Saved: $CsvPath"
}
Disconnect-MgGraph | Out-Null

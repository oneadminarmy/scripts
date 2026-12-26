<#
.SYNOPSIS
    Read-only check: is this tenant ready to enroll its first Windows laptops in Intune?

.DESCRIPTION
    Prints one line per item:
      PASS   ready
      TODO   not set up yet
      CHECK  the script could not read it, so look in the portal
    It changes nothing. Run it before you start, and again after New-IntuneStarterPolicies.ps1.

    Checks: Intune licenses assigned, Intune set as the MDM authority, automatic enrollment scope,
    the pilot group, a Windows compliance policy and an update ring assigned to somebody, devices with
    no policy marked not compliant, and how many Windows devices are enrolled and compliant.

    "No policy means not compliant" should be the LAST thing you turn on, just before you require
    compliant devices in Conditional Access. TODO is the right answer until then.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft Intune Plan 1 (included in Microsoft 365 Business Premium). Role: Global Reader.
    From the One Admin Army video "Intune Setup From Zero for a Small Org".

.PARAMETER PilotGroupName
    The group your pilot policies are assigned to. Default: SG-Intune-Pilot.

.EXAMPLE
    .\Get-IntuneReadiness.ps1
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidatePattern('^[A-Za-z0-9 _.-]{1,64}$')]
    [string]$PilotGroupName = 'SG-Intune-Pilot'
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Host 'Installing Microsoft.Graph.Authentication...'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication
Connect-MgGraph -NoWelcome -Scopes @(
    'Organization.Read.All', 'User.Read.All', 'Group.Read.All', 'Policy.Read.All',
    'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All')

$results = [System.Collections.Generic.List[object]]::new()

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

function Test-Item {
    # The block returns @{ Pass = $true or $false; Detail = '...' }. An item we cannot read is CHECK.
    param([string]$Name, [scriptblock]$Test, [string]$Portal)
    $before = $Error.Count
    try {
        $r = & $Test
        $status = if ($r.Pass) { 'PASS' } else { 'TODO' }
        $detail = $r.Detail
    }
    catch {
        $status = 'CHECK'
        $detail = $Portal
        Write-Verbose "$Name : $($_.Exception.Message)"
        while ($Error.Count -gt $before) { $Error.RemoveAt(0) }
    }
    $results.Add([pscustomobject]@{ Status = $status; Item = $Name; Detail = $detail })
}

Test-Item 'Intune licenses' {
    $n = 0
    foreach ($u in (Get-AllPages -Uri 'v1.0/users?$select=id,assignedPlans&$top=999')) {
        if (@($u['assignedPlans'] | Where-Object { $_ -and $_['service'] -eq 'SCO' -and $_['capabilityStatus'] -eq 'Enabled' }).Count) { $n++ }
    }
    @{ Pass = ($n -gt 0); Detail = "$n user(s) licensed" }
} 'see Users > Licenses'

Test-Item 'Intune is the MDM authority' {
    $id = @(Get-AllPages -Uri 'v1.0/organization?$select=id')[0]['id']
    $a = (Invoke-MgGraphRequest -Method GET -Uri "v1.0/organization/$id`?`$select=mobileDeviceManagementAuthority" -OutputType HashTable)['mobileDeviceManagementAuthority']
    if (-not $a) { throw 'no value returned' }
    @{ Pass = ("$a" -eq 'intune'); Detail = "$a" }
} 'see Tenant administration'

Test-Item 'Automatic enrollment' {
    # Microsoft only offers this one to a signed-in admin, so app-only runs always show CHECK
    $p = @(Get-AllPages -Uri 'beta/policies/mobileDeviceManagementPolicies' | Where-Object { $_['displayName'] -eq 'Microsoft Intune' })[0]
    if (-not $p) { throw 'Microsoft Intune not listed' }
    @{ Pass = ("$($p['appliesTo'])" -ne 'none'); Detail = "MDM user scope: $($p['appliesTo'])" }
} 'see Enrollment > Windows'

Test-Item 'Pilot group' {
    $g = @(Get-AllPages -Uri "v1.0/groups?`$filter=displayName eq '$PilotGroupName'&`$select=id")
    if ($g.Count -eq 0) { return @{ Pass = $false; Detail = "$PilotGroupName is missing" } }
    if ($g.Count -gt 1) { return @{ Pass = $false; Detail = "$($g.Count) groups share this name" } }
    $groupId = $g[0]['id']
    $m = @(Get-AllPages -Uri "v1.0/groups/$groupId/members?`$select=id&`$top=999").Count
    @{ Pass = ($m -gt 0); Detail = "$PilotGroupName, $m member(s)" }
} 'see Groups'

Test-Item 'Windows compliance policy' {
    $all = @(Get-AllPages -Uri 'v1.0/deviceManagement/deviceCompliancePolicies?$expand=assignments' |
            Where-Object { $_['@odata.type'] -eq '#microsoft.graph.windows10CompliancePolicy' })
    $n = @($all | Where-Object { @($_['assignments'] | Where-Object { $_ }).Count }).Count
    @{ Pass = ($n -gt 0); Detail = "$($all.Count) found, $n assigned" }
} 'see Devices > Compliance'

Test-Item 'Windows update ring' {
    $all = @(Get-AllPages -Uri 'v1.0/deviceManagement/deviceConfigurations?$expand=assignments' |
            Where-Object { $_['@odata.type'] -eq '#microsoft.graph.windowsUpdateForBusinessConfiguration' })
    $n = @($all | Where-Object { @($_['assignments'] | Where-Object { $_ }).Count }).Count
    @{ Pass = ($n -gt 0); Detail = "$($all.Count) found, $n assigned" }
} 'see Devices > Windows updates'

Test-Item 'Windows devices enrolled' {
    $d = @(Get-AllPages -Uri 'v1.0/deviceManagement/managedDevices?$select=id,operatingSystem,complianceState' |
            Where-Object { "$($_['operatingSystem'])" -like 'Windows*' })
    $ok = @($d | Where-Object { $_['complianceState'] -eq 'compliant' }).Count
    @{ Pass = ($d.Count -gt 0); Detail = "$($d.Count) enrolled, $ok compliant" }
} 'see Devices > Windows'

Test-Item 'No policy = not compliant' {
    $s = (Invoke-MgGraphRequest -Method GET -Uri 'v1.0/deviceManagement?$select=settings' -OutputType HashTable)['settings']
    if ($null -eq $s) { throw 'no settings returned' }
    @{ Pass = [bool]$s['secureByDefault']; Detail = $(if ($s['secureByDefault']) { 'on' } else { 'off (turn on last)' }) }
} 'see Compliance settings'

foreach ($r in $results) { Write-Output ('{0,-6}{1,-29}{2}' -f $r.Status, $r.Item, $r.Detail) }
$todo = @($results | Where-Object { $_.Status -eq 'TODO' }).Count
$check = @($results | Where-Object { $_.Status -eq 'CHECK' }).Count
Write-Output "$($results.Count) items: $todo to do, $check to check by hand. Nothing was changed."
Disconnect-MgGraph | Out-Null

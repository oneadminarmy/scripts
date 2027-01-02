<#
.SYNOPSIS
    Creates a hotpatch pilot in Intune: a device group, a quality update policy with hotpatch allowed,
    and a policy that turns on virtualization-based security (VBS).

.DESCRIPTION
    SG-Hotpatch-Pilot     A security group for devices. Add names with -PilotDevices, or in Entra later.
    OAA - Hotpatch pilot  Windows quality update policy. Hotpatch: Allow. Monthly and out-of-band security
                          updates are approved automatically. Preview and other updates wait for you.
    OAA - VBS on          Settings catalog policy that turns on VBS, which hotpatch needs. A device that
                          did not have VBS running restarts once to start it.

    Nothing reaches a device outside the pilot group. Your update ring stays as it is: its deadlines and
    restart rules still apply in the baseline months, when every device has to restart.

    Preview by default. Add -Apply to create, or -Apply -WhatIf to see each step.
    Safe to repeat: whatever exists is left as it is, only missing devices and assignments are added, and
    nothing is ever removed.

    The policies use the Graph beta endpoint, because version 1.0 does not offer them. Microsoft can
    change beta endpoints without notice.

    To undo: delete both policies, then the group. Deleting the VBS policy may not turn VBS off on a
    device that already has it.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft Intune Plan 1 and a license with hotpatch rights: Microsoft 365 Business Premium,
    Windows Enterprise E3 or E5, Microsoft 365 F3, or Windows Education A3 or A5.
    Roles: Intune Administrator, plus Groups Administrator for the group.
    From the One Admin Army video "Hotpatch in Intune: Patch Windows Without Reboots".

.PARAMETER PilotDevices
    Device names as Entra ID shows them, such as HL-LT-011. Optional.

.PARAMETER GroupName
    Default: SG-Hotpatch-Pilot.

.PARAMETER DeferralDays
    Days to wait after Microsoft releases a security update. Default 0 for a pilot. Microsoft advises
    staying under 3.

.PARAMETER Apply
    Create the pilot. Without it the script only shows the plan.

.EXAMPLE
    .\New-HotpatchPilot.ps1
    .\New-HotpatchPilot.ps1 -Apply -WhatIf
    .\New-HotpatchPilot.ps1 -PilotDevices HL-LT-011, HL-PC-004 -Apply
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$PilotDevices = @(),

    [ValidatePattern('^[A-Za-z0-9 _.-]{1,64}$')]
    [string]$GroupName = 'SG-Hotpatch-Pilot',

    [ValidateRange(0, 30)]
    [int]$DeferralDays = 0,

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Host 'Installing Microsoft.Graph.Authentication...'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

$scopes = if ($Apply) { @('Device.Read.All', 'Group.ReadWrite.All', 'DeviceManagementConfiguration.ReadWrite.All') }
else { @('Device.Read.All', 'Group.Read.All', 'DeviceManagementConfiguration.Read.All') }
Connect-MgGraph -Scopes $scopes -NoWelcome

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

function Invoke-GraphWrite {
    # A new group can take a little while to reach every Microsoft service, so "not found" style answers
    # are retried. "Already exist" means the work is done. Handled errors are removed from $Error.
    # Anything else stops the script with Graph's own reason, without the response headers around it.
    param([string]$Uri, [hashtable]$Body)
    $json = $Body | ConvertTo-Json -Depth 20
    for ($try = 1; $try -le 8; $try++) {
        $before = $Error.Count
        try { return Invoke-MgGraphRequest -Method POST -Uri $Uri -Body $json -ContentType 'application/json' -OutputType HashTable }
        catch {
            $msg = "$($_.Exception.Message) $($_.ErrorDetails.Message)"
            $done = $msg -match 'already exist'
            if (-not $done -and ($try -eq 8 -or $msg -notmatch 'NotFound|not found|does not exist')) {
                $reason = if ($msg -match '(?s)"message"\s*:\s*(.+)$') { $Matches[1] -replace '\\+r|\\+n|[\\"{}]', ' ' -replace '\s+', ' ' } else { $msg }
                throw "Graph refused POST ${Uri}: $($reason.Trim())"
            }
            while ($Error.Count -gt $before) { $Error.RemoveAt(0) }
            if ($done) { return }
            Start-Sleep -Seconds 10
        }
    }
}

function Wait-Listed {
    # Lists can lag behind a create. Waiting here keeps a second run from creating a duplicate.
    param([string]$Uri, [string]$Id)
    for ($try = 1; $try -le 12; $try++) {
        if (@(Get-AllPages -Uri $Uri | Where-Object { $_['id'] -eq $Id }).Count) { return }
        Start-Sleep -Seconds 5
    }
}

# 1. Find every device first, so a typo stops the script before anything changes
$wanted = @(foreach ($name in ($PilotDevices | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Sort-Object -Unique)) {
        $safe = $name.Replace("'", "''")
        $filter = [uri]::EscapeDataString("displayName eq '$safe'")
        $found = @(Get-AllPages -Uri "v1.0/devices?`$filter=$filter&`$select=id")
        if ($found.Count -ne 1) { throw "'$name' matches $($found.Count) devices in Entra ID. Add it to the group by hand." }
        [pscustomobject]@{ Name = $name; Id = $found[0]['id'] }
    })

# 2. The pilot group
$groupUri = "v1.0/groups?`$filter=displayName eq '$GroupName'&`$select=id,securityEnabled,groupTypes"
$groups = @(Get-AllPages -Uri $groupUri)
if ($groups.Count -gt 1) { throw "$($groups.Count) groups are named '$GroupName'. Use another -GroupName." }
$groupId = $null
$memberIds = @()
if ($groups.Count -eq 1) {
    if (-not $groups[0]['securityEnabled'] -or @($groups[0]['groupTypes'] | Where-Object { $_ }).Count) {
        throw "'$GroupName' is not a plain, assigned security group. Use another -GroupName."
    }
    $groupId = $groups[0]['id']
    $memberIds = @(Get-AllPages -Uri "v1.0/groups/$groupId/members?`$select=id&`$top=999" | ForEach-Object { $_['id'] })
}
$newMembers = @($wanted | Where-Object { $memberIds -notcontains $_.Id })

# 3. The two policies
$vbsId = 'device_vendor_msft_policy_config_deviceguard_enablevirtualizationbasedsecurity'
$items = @(
    @{ Name = 'OAA - Hotpatch pilot'; NameKey = 'displayName'; Kind = 'quality update policy'
       Path = 'beta/deviceManagement/windowsQualityUpdatePolicies'
       Body = @{
            '@odata.type'    = '#microsoft.graph.windowsQualityUpdatePolicy'
            displayName      = 'OAA - Hotpatch pilot'
            description      = 'Pilot: security updates without a restart where the device supports it'
            hotpatchEnabled  = $true
            # A waiting period only goes with automatic approval. Microsoft lists it as not applicable to manual.
            approvalSettings = @(
                @{ windowsQualityUpdateCadence = 'monthly'; windowsQualityUpdateCategory = 'security'; approvalMethodType = 'automatic'; deferredDeploymentInDay = $DeferralDays }
                @{ windowsQualityUpdateCadence = 'monthly'; windowsQualityUpdateCategory = 'nonSecurity'; approvalMethodType = 'manual' }
                @{ windowsQualityUpdateCadence = 'outOfBand'; windowsQualityUpdateCategory = 'security'; approvalMethodType = 'automatic'; deferredDeploymentInDay = $DeferralDays }
                @{ windowsQualityUpdateCadence = 'outOfBand'; windowsQualityUpdateCategory = 'nonSecurity'; approvalMethodType = 'manual' }
            )
        } },
    @{ Name = 'OAA - VBS on'; NameKey = 'name'; Kind = 'settings catalog policy'
       Path = 'beta/deviceManagement/configurationPolicies'
       Body = @{
            name         = 'OAA - VBS on'
            description  = 'Pilot: turns on virtualization-based security, which hotpatch needs'
            platforms    = 'windows10'
            technologies = 'mdm'
            settings     = @(@{
                    '@odata.type'   = '#microsoft.graph.deviceManagementConfigurationSetting'
                    settingInstance = @{
                        '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                        settingDefinitionId = $vbsId
                        choiceSettingValue  = @{
                            '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'
                            value         = "$($vbsId)_1"
                            children      = @()
                        }
                    }
                })
        } }
)
foreach ($i in $items) {
    $match = @(Get-AllPages -Uri $i.Path | Where-Object { $_[$i.NameKey] -eq $i.Name })
    if ($match.Count -gt 1) { throw "$($match.Count) policies are named '$($i.Name)'. Rename or delete the extra ones." }
    $i.Id = if ($match.Count) { $match[0]['id'] }
    $i.Targets = @(if ($i.Id) { Get-AllPages -Uri "$($i.Path)/$($i.Id)/assignments" | ForEach-Object { $_['target'] } })
    $i.Assigned = [bool]($groupId -and @($i.Targets | Where-Object {
                $_['groupId'] -eq $groupId -and $_['@odata.type'] -eq '#microsoft.graph.groupAssignmentTarget' }).Count)
    if ($match.Count -and $i.NameKey -eq 'displayName' -and -not $match[0]['hotpatchEnabled']) {
        Write-Warning "'$($i.Name)' exists but hotpatch is set to Block. Change it in Intune."
    }
}

# 4. Show the plan
Write-Host ('{0,-24}{1}' -f $GroupName, $(if ($groupId) { "exists, $($newMembers.Count) device(s) to add" } else { "to create, $($wanted.Count) device(s)" }))
foreach ($i in $items) {
    Write-Host ('{0,-24}{1}' -f $i.Name, $(if (-not $i.Id) { 'to create and assign' } elseif (-not $i.Assigned) { 'exists, to assign' } else { 'exists, assigned' }))
}
if ($groupId -and -not $newMembers.Count -and -not @($items | Where-Object { -not $_.Id -or -not $_.Assigned }).Count) {
    Write-Host 'Nothing to change.'
    Disconnect-MgGraph | Out-Null
    return
}
if (-not $Apply) {
    Write-Host 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply.'
    Disconnect-MgGraph | Out-Null
    return
}

# 5. Create. In a -WhatIf preview the IDs do not exist yet, so each step only prints its plan.
if (-not $groupId -and $PSCmdlet.ShouldProcess($GroupName, 'Create security group')) {
    $groupId = (Invoke-MgGraphRequest -Method POST -Uri 'v1.0/groups' -ContentType 'application/json' -OutputType HashTable -Body (@{
                displayName = $GroupName; description = 'Hotpatch pilot: devices that patch without a restart'
                mailEnabled = $false; mailNickname = ($GroupName -replace '[^A-Za-z0-9]', '').ToLowerInvariant(); securityEnabled = $true
            } | ConvertTo-Json))['id']
    Wait-Listed -Uri $groupUri -Id $groupId
    Write-Host "Created group: $GroupName"
}
foreach ($m in $newMembers) {
    if ($PSCmdlet.ShouldProcess($m.Name, "Add to $GroupName") -and $groupId) {
        Invoke-GraphWrite -Uri "v1.0/groups/$groupId/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$($m.Id)" } | Out-Null
        Write-Host "  Added: $($m.Name)"
    }
}
foreach ($i in $items) {
    if (-not $i.Id -and $PSCmdlet.ShouldProcess($i.Name, "Create $($i.Kind)")) {
        $created = Invoke-GraphWrite -Uri $i.Path -Body $i.Body
        $i.Id = if ($created) { $created['id'] }
        if (-not $i.Id) { throw "Graph did not return an ID for '$($i.Name)'. Check Intune before you run this again." }
        Wait-Listed -Uri $i.Path -Id $i.Id
        Write-Host "Created: $($i.Name)"
    }
    if (-not $i.Assigned -and $PSCmdlet.ShouldProcess($i.Name, "Assign to $GroupName") -and $i.Id -and $groupId) {
        # "assign" replaces the whole list, so send back whatever was assigned before
        $targets = @($i.Targets | Where-Object { $_ }) + @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $groupId }
        Invoke-GraphWrite -Uri "$($i.Path)/$($i.Id)/assign" -Body @{ assignments = @($targets | ForEach-Object { @{ target = $_ } }) } | Out-Null
        Write-Host "  Assigned to $GroupName"
    }
}
if (-not $WhatIfPreference) {
    Write-Host 'Next: add pilot devices to the group, restart each one once, then run Get-HotpatchReadiness.ps1.'
}
Disconnect-MgGraph | Out-Null

<#
.SYNOPSIS
    Creates the Intune starter set from the video: a pilot group, a Windows compliance policy and an
    update ring, both assigned to the pilot group only.

.DESCRIPTION
    SG-Intune-Pilot               A security group with the people you name
    OAA - Windows compliance      BitLocker, Secure Boot, TPM, firewall, antivirus, antispyware,
                                  Defender with real-time protection, and a minimum Windows version.
                                  A failing device gets one day before it is marked not compliant.
    OAA - Windows update ring     Monthly updates after 2 days, 1-day deadline plus 1 day of grace.
                                  Yearly feature updates after 30 days. Users cannot pause updates.

    Nothing reaches anybody outside the pilot group, and nothing blocks sign-in: a compliance policy only
    reports until a Conditional Access policy requires a compliant device. The update ring does change
    how pilot laptops install updates and restart.

    Preview by default. Add -Apply to create, or -Apply -WhatIf to see each step.
    Safe to repeat: anything that already exists is left as it is, only missing pilot members and missing
    pilot assignments are added, and nobody is ever removed.

    The compliance policy uses the Graph beta endpoint, because version 1.0 does not offer the firewall,
    antivirus and Defender rules. Microsoft can change beta endpoints without notice.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft Intune Plan 1 (included in Microsoft 365 Business Premium).
    Roles: Intune Administrator, plus Groups Administrator for the pilot group.
    From the One Admin Army video "Intune Setup From Zero for a Small Org".

.PARAMETER PilotUsers
    Full sign-in names (sam.okafor@harborlane.example) or just the part before the @.

.PARAMETER PilotGroupName
    Default: SG-Intune-Pilot.

.PARAMETER MinimumWindowsVersion
    Oldest Windows build that counts as compliant. Default 10.0.26200.0, which is Windows 11 25H2.
    Windows 11 Pro 24H2 stopped getting updates in October 2026. If you run Enterprise 24H2, which is
    still supported, use 10.0.26100.0.

.PARAMETER Apply
    Create the set. Without it the script only shows the plan.

.EXAMPLE
    .\New-IntuneStarterPolicies.ps1 -PilotUsers sam.okafor, rosa.delgado
    .\New-IntuneStarterPolicies.ps1 -PilotUsers sam.okafor, rosa.delgado -Apply -WhatIf
    .\New-IntuneStarterPolicies.ps1 -PilotUsers sam.okafor, rosa.delgado -Apply
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string[]]$PilotUsers,

    [ValidatePattern('^[A-Za-z0-9 _.-]{1,64}$')]
    [string]$PilotGroupName = 'SG-Intune-Pilot',

    [ValidatePattern('^\d+\.\d+\.\d+\.\d+$')]
    [string]$MinimumWindowsVersion = '10.0.26200.0',

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Host 'Installing Microsoft.Graph.Authentication...'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

$scopes = if ($Apply) { @('User.Read.All', 'Group.ReadWrite.All', 'DeviceManagementConfiguration.ReadWrite.All') }
else { @('User.Read.All', 'Group.Read.All', 'DeviceManagementConfiguration.Read.All') }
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
    param([string]$Uri, [hashtable]$Body)
    $json = $Body | ConvertTo-Json -Depth 10
    for ($try = 1; $try -le 8; $try++) {
        $before = $Error.Count
        try { return Invoke-MgGraphRequest -Method POST -Uri $Uri -Body $json -ContentType 'application/json' -OutputType HashTable }
        catch {
            $msg = "$($_.Exception.Message) $($_.ErrorDetails.Message)"
            $done = $msg -match 'already exist'
            if (-not $done -and ($try -eq 8 -or $msg -notmatch 'NotFound|not found|does not exist')) { throw }
            while ($Error.Count -gt $before) { $Error.RemoveAt(0) }
            if ($done) { return }
            Start-Sleep -Seconds 10
        }
    }
}

# 1. Find every person first, so a typo stops the script before anything changes
$people = @(foreach ($name in ($PilotUsers | ForEach-Object { $_.Trim() } | Sort-Object -Unique)) {
        $safe = $name.Replace("'", "''")
        $filter = if ($name -like '*@*') { "userPrincipalName eq '$safe'" } else { "startswith(userPrincipalName,'$safe@')" }
        $found = @(Get-AllPages -Uri "v1.0/users?`$filter=$([uri]::EscapeDataString($filter))&`$select=id")
        if ($found.Count -ne 1) { throw "'$name' matches $($found.Count) users. Use the full sign-in name." }
        [pscustomobject]@{ Name = $name; Id = $found[0]['id'] }
    })

# 2. The pilot group
$groups = @(Get-AllPages -Uri "v1.0/groups?`$filter=displayName eq '$PilotGroupName'&`$select=id,securityEnabled,groupTypes")
if ($groups.Count -gt 1) { throw "$($groups.Count) groups are named '$PilotGroupName'. Use another -PilotGroupName." }
$groupId = $null
$memberIds = @()
if ($groups.Count -eq 1) {
    if (-not $groups[0]['securityEnabled'] -or @($groups[0]['groupTypes'] | Where-Object { $_ }).Count) {
        throw "'$PilotGroupName' is not a plain, assigned security group. Use another -PilotGroupName."
    }
    $groupId = $groups[0]['id']
    $memberIds = @(Get-AllPages -Uri "v1.0/groups/$groupId/members?`$select=id&`$top=999" | ForEach-Object { $_['id'] })
}
$newMembers = @($people | Where-Object { $memberIds -notcontains $_.Id })

# 3. The two policies
$items = @(
    @{ Name = 'OAA - Windows compliance'; Kind = 'compliance policy'; Path = 'beta/deviceManagement/deviceCompliancePolicies'
       Type = '#microsoft.graph.windows10CompliancePolicy'
       Body = @{
            description            = 'Pilot: encrypted, protected and supported Windows devices'
            bitLockerEnabled       = $true
            secureBootEnabled      = $true
            tpmRequired            = $true
            activeFirewallRequired = $true
            antivirusRequired      = $true
            antiSpywareRequired    = $true
            defenderEnabled        = $true
            rtpEnabled             = $true
            osMinimumVersion       = $MinimumWindowsVersion
            # "PasswordRequired" is the fixed rule name Intune expects here. It does not require a password.
            scheduledActionsForRule = @(@{
                    ruleName = 'PasswordRequired'
                    scheduledActionConfigurations = @(@{ actionType = 'block'; gracePeriodHours = 24 })
                })
        } },
    @{ Name = 'OAA - Windows update ring'; Kind = 'update ring'; Path = 'v1.0/deviceManagement/deviceConfigurations'
       Type = '#microsoft.graph.windowsUpdateForBusinessConfiguration'
       Body = @{
            description                         = 'Pilot: monthly updates after 2 days, feature updates after 30'
            automaticUpdateMode                 = 'windowsDefault'
            microsoftUpdateServiceAllowed       = $true
            driversExcluded                     = $false
            qualityUpdatesDeferralPeriodInDays  = 2
            featureUpdatesDeferralPeriodInDays  = 30
            featureUpdatesRollbackWindowInDays  = 30
            deadlineForQualityUpdatesInDays     = 1
            deadlineForFeatureUpdatesInDays     = 2
            deadlineGracePeriodInDays           = 1
            postponeRebootUntilAfterDeadline    = $false
            userPauseAccess                     = 'disabled'
            userWindowsUpdateScanAccess         = 'enabled'
            updateNotificationLevel             = 'defaultNotifications'
        } }
)
foreach ($i in $items) {
    $match = @(Get-AllPages -Uri "$($i.Path)?`$expand=assignments" |
            Where-Object { $_['displayName'] -eq $i.Name -and $_['@odata.type'] -eq $i.Type })
    if ($match.Count -gt 1) { throw "$($match.Count) policies are named '$($i.Name)'. Rename or delete the extra ones." }
    $i.Id = if ($match.Count) { $match[0]['id'] }
    $i.Targets = @(if ($match.Count) { $match[0]['assignments'] | Where-Object { $_ } | ForEach-Object { $_['target'] } })
    $i.Assigned = [bool]($groupId -and @($i.Targets | Where-Object {
                $_['groupId'] -eq $groupId -and $_['@odata.type'] -eq '#microsoft.graph.groupAssignmentTarget' }).Count)
}

# 4. Show the plan
Write-Host ('{0,-28}{1}' -f $PilotGroupName, $(if ($groupId) { "exists, $($newMembers.Count) member(s) to add" } else { "to create, $($people.Count) member(s)" }))
foreach ($i in $items) {
    Write-Host ('{0,-28}{1}' -f $i.Name, $(if (-not $i.Id) { 'to create and assign' } elseif (-not $i.Assigned) { 'exists, to assign' } else { 'exists, assigned' }))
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
if (-not $groupId -and $PSCmdlet.ShouldProcess($PilotGroupName, 'Create security group')) {
    $groupId = (Invoke-MgGraphRequest -Method POST -Uri 'v1.0/groups' -ContentType 'application/json' -OutputType HashTable -Body (@{
                displayName = $PilotGroupName; description = 'Intune pilot: first users to get device policies'
                mailEnabled = $false; mailNickname = ($PilotGroupName -replace '[^A-Za-z0-9]', '').ToLowerInvariant(); securityEnabled = $true
            } | ConvertTo-Json))['id']
    Write-Host "Created group: $PilotGroupName"
}
foreach ($p in $newMembers) {
    if ($PSCmdlet.ShouldProcess($p.Name, "Add to $PilotGroupName") -and $groupId) {
        Invoke-GraphWrite -Uri "v1.0/groups/$groupId/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$($p.Id)" } | Out-Null
        Write-Host "  Added: $($p.Name)"
    }
}
foreach ($i in $items) {
    if (-not $i.Id -and $PSCmdlet.ShouldProcess($i.Name, "Create $($i.Kind)")) {
        $body = $i.Body + @{ '@odata.type' = $i.Type; displayName = $i.Name }
        $i.Id = (Invoke-MgGraphRequest -Method POST -Uri $i.Path -Body ($body | ConvertTo-Json -Depth 10) -ContentType 'application/json' -OutputType HashTable)['id']
        Write-Host "Created: $($i.Name)"
    }
    if (-not $i.Assigned -and $PSCmdlet.ShouldProcess($i.Name, "Assign to $PilotGroupName") -and $i.Id -and $groupId) {
        # "assign" replaces the whole list, so send back whatever was assigned before
        $targets = @($i.Targets | Where-Object { $_ }) + @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $groupId }
        Invoke-GraphWrite -Uri "$($i.Path)/$($i.Id)/assign" -Body @{ assignments = @($targets | ForEach-Object { @{ target = $_ } }) } | Out-Null
        Write-Host "  Assigned to $PilotGroupName"
    }
}
if (-not $WhatIfPreference) {
    Write-Host 'Next: join a pilot laptop, wait for its first sync, then run Get-IntuneReadiness.ps1.'
}
Disconnect-MgGraph | Out-Null

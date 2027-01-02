<#
.SYNOPSIS
    Creates an Intune policy that watches for what fake IT support does after it gets remote control.

.DESCRIPTION
    Four attack surface reduction (ASR) rules, all in Audit mode. Audit records a match and blocks nothing:
      - Use of copied or impersonated system tools
      - Potentially obfuscated scripts
      - JavaScript or VBScript launching downloaded programs
      - Programs that are new, rare or not on a trusted list

    Read the results for two weeks in the Microsoft Defender portal (Reports > Attack surface reduction
    rules). Add exclusions for the business apps you recognize. Then open the policy in Intune under
    Devices > Configuration and change each rule from Audit to Block.

    Preview by default. Add -Apply to create, or -Apply -WhatIf to see each step.
    Safe to repeat: an existing policy is left as it is, and only a missing assignment is added.

    The policy uses the Graph beta endpoint, because version 1.0 does not offer the settings catalog.
    Microsoft can change beta endpoints without notice.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft Intune Plan 1, and Microsoft Defender Antivirus as the active antivirus with
    real-time and cloud-delivered protection on. Microsoft 365 Business Premium includes what you need.
    Role: Intune Administrator.
    From the One Admin Army video "Fake IT Support on Teams: Lock Down External Chat".

.PARAMETER GroupName
    The existing group to watch first, such as SG-Warehouse.

.PARAMETER Apply
    Create the policy. Without it the script only shows the plan.

.EXAMPLE
    .\New-FakeSupportAuditPolicy.ps1 -GroupName SG-Warehouse
    .\New-FakeSupportAuditPolicy.ps1 -GroupName SG-Warehouse -Apply -WhatIf
    .\New-FakeSupportAuditPolicy.ps1 -GroupName SG-Warehouse -Apply
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9 _.-]{1,64}$')]
    [string]$GroupName,

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'
$policyName = 'OAA - Fake support audit'
$path = 'beta/deviceManagement/configurationPolicies'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Host 'Installing Microsoft.Graph.Authentication...'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

$scopes = if ($Apply) { @('Group.Read.All', 'DeviceManagementConfiguration.ReadWrite.All') }
else { @('Group.Read.All', 'DeviceManagementConfiguration.Read.All') }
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

# 1. The group has to exist already
$groups = @(Get-AllPages -Uri "v1.0/groups?`$filter=displayName eq '$GroupName'&`$select=id")
if ($groups.Count -ne 1) { throw "$($groups.Count) groups are named '$GroupName'. Create it, or use another -GroupName." }
$groupId = $groups[0]['id']

# 2. The rules. Intune's own names for the four settings, each with its Audit value.
$asr = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules'
$rules = [ordered]@{
    'Copied or impersonated system tools'     = 'blockuseofcopiedorimpersonatedsystemtools'
    'Obfuscated scripts'                      = 'blockexecutionofpotentiallyobfuscatedscripts'
    'Scripts launching downloaded programs'   = 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent'
    'New, rare or untrusted programs'         = 'blockexecutablefilesrunningunlesstheymeetprevalenceagetrustedlistcriterion'
}
$children = @(foreach ($r in $rules.Values) {
        @{
            '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
            settingDefinitionId = "$($asr)_$r"
            choiceSettingValue  = @{
                '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'
                value         = "$($asr)_$($r)_audit"
                children      = @()
            }
        }
    })
$body = @{
    name         = $policyName
    description  = 'Audit only: records what fake IT support does after it gets remote control'
    platforms    = 'windows10'
    technologies = 'mdm'
    settings     = @(@{
            '@odata.type'   = '#microsoft.graph.deviceManagementConfigurationSetting'
            settingInstance = @{
                '@odata.type'               = '#microsoft.graph.deviceManagementConfigurationGroupSettingCollectionInstance'
                settingDefinitionId         = $asr
                groupSettingCollectionValue = @(@{ children = $children })
            }
        })
}

# 3. What is there now
$match = @(Get-AllPages -Uri $path | Where-Object { $_['name'] -eq $policyName })
if ($match.Count -gt 1) { throw "$($match.Count) policies are named '$policyName'. Rename or delete the extra ones." }
$id = if ($match.Count) { $match[0]['id'] }
$targets = @(if ($id) { Get-AllPages -Uri "$path/$id/assignments" | ForEach-Object { $_['target'] } })
$assigned = [bool]@($targets | Where-Object {
        $_['groupId'] -eq $groupId -and $_['@odata.type'] -eq '#microsoft.graph.groupAssignmentTarget' }).Count

foreach ($r in $rules.Keys) { Write-Host ('Audit   {0}' -f $r) }
if ($id -and $assigned) {
    Write-Host "Policy exists and is assigned to $GroupName. Nothing to change."
    Disconnect-MgGraph | Out-Null
    return
}
if (-not $Apply) {
    Write-Host "Planned: $(if ($id) { 'assign' } else { 'create and assign' }) '$policyName' to $GroupName"
    Write-Host 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply.'
    Disconnect-MgGraph | Out-Null
    return
}

# 4. Create and assign. In a -WhatIf preview there is no ID yet, so each step only prints its plan.
if (-not $id -and $PSCmdlet.ShouldProcess($policyName, 'Create audit policy')) {
    $id = (Invoke-MgGraphRequest -Method POST -Uri $path -Body ($body | ConvertTo-Json -Depth 20) -ContentType 'application/json' -OutputType HashTable)['id']
    # The list can lag behind a create. Waiting keeps a second run from creating a duplicate.
    for ($try = 1; $try -le 12; $try++) {
        if (@(Get-AllPages -Uri $path | Where-Object { $_['id'] -eq $id }).Count) { break }
        Start-Sleep -Seconds 5
    }
    Write-Host "Created: $policyName"
}
if (-not $assigned -and $PSCmdlet.ShouldProcess($policyName, "Assign to $GroupName") -and $id) {
    # "assign" replaces the whole list, so send back whatever was assigned before
    $all = @($targets | Where-Object { $_ }) + @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $groupId }
    Invoke-MgGraphRequest -Method POST -Uri "$path/$id/assign" -ContentType 'application/json' -OutputType HashTable `
        -Body (@{ assignments = @($all | ForEach-Object { @{ target = $_ } }) } | ConvertTo-Json -Depth 20) | Out-Null
    Write-Host "Assigned to $GroupName"
}
if (-not $WhatIfPreference) {
    Write-Host 'Next: check the ASR rules report in the Defender portal in two weeks, then switch to Block.'
}
Disconnect-MgGraph | Out-Null

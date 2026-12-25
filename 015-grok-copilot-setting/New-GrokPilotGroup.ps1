<#
.SYNOPSIS
    Creates a small Entra ID security group for a Grok in Copilot pilot and adds the people you name.
    Previews by default.

.DESCRIPTION
    The SpaceXSI (Grok) setting in the Microsoft 365 admin center can be limited to users or Microsoft
    Entra ID security groups. This script prepares that group, and nothing else. It does NOT change the
    SpaceXSI setting, and it does NOT set up usage-based billing: do both in the admin center.

    Use the same group in both places, so the people who may use Grok are the people you budgeted for.

    Safe to repeat: an existing group is reused, only missing people are added, and nobody is ever
    removed. A group with the same name that isn't a plain, assigned security group stops the script.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Works with Microsoft Entra ID Free. Role: Groups Administrator or User Administrator.
    Graph permissions (delegated): User.Read.All and Group.Read.All to preview,
    Group.ReadWrite.All with -Apply.

.PARAMETER Members
    The pilot users: full sign-in names (dana.whitfield@harborlane.example) or just the part before the @.

.PARAMETER GroupName
    Default: SG-Grok-Pilot.

.PARAMETER Apply
    Make the changes. Without it, the script only shows the plan.

.EXAMPLE
    .\New-GrokPilotGroup.ps1 -Members glen.harper, dana.whitfield
    .\New-GrokPilotGroup.ps1 -Members glen.harper, dana.whitfield -Apply -WhatIf
    .\New-GrokPilotGroup.ps1 -Members glen.harper, dana.whitfield -Apply
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Members,

    [ValidatePattern('^[A-Za-z0-9 _.-]{1,64}$')]
    [string]$GroupName = 'SG-Grok-Pilot',

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

foreach ($m in @('Microsoft.Graph.Authentication')) {
    if (-not (Get-Module -ListAvailable -Name $m)) {
        Write-Host "Installing $m..."
        Install-Module -Name $m -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
    }
    Import-Module -Name $m
}

$scopes = @('User.Read.All', 'Group.Read.All')
if ($Apply) { $scopes = @('User.Read.All', 'Group.ReadWrite.All') }
Connect-MgGraph -Scopes $scopes -NoWelcome

function Get-AllPages {
    param([string]$Uri)
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HashTable
        foreach ($i in @($page['value'])) { if ($i) { $items.Add($i) } }
        $Uri = $page['@odata.nextLink']
    }
    return $items
}

function Add-Member {
    # A new group can take a few seconds to reach every Graph replica, so "not found" is retried.
    # "Already exist" means the work is done. Handled errors are removed from $Error.
    param([string]$GroupId, [string]$UserId)
    $json = @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$UserId" } | ConvertTo-Json
    for ($try = 1; $try -le 8; $try++) {
        $before = $Error.Count
        try {
            Invoke-MgGraphRequest -Method POST -Uri "v1.0/groups/$GroupId/members/`$ref" -Body $json -ContentType 'application/json' | Out-Null
            return
        }
        catch {
            $msg = "$($_.Exception.Message) $($_.ErrorDetails.Message)"
            $done = $msg -match 'already exist'
            if (-not $done -and ($try -eq 8 -or $msg -notmatch 'NotFound|does not exist')) { throw }
            while ($Error.Count -gt $before) { $Error.RemoveAt(0) }
            if ($done) { return }
            Start-Sleep -Seconds 10
        }
    }
}

# 1. Find every person first, so a typo stops the script before anything changes
$people = foreach ($name in ($Members | ForEach-Object { $_.Trim() } | Sort-Object -Unique)) {
    $safe = $name.Replace("'", "''")
    $filter = if ($name -like '*@*') { "userPrincipalName eq '$safe'" } else { "startswith(userPrincipalName,'$safe@')" }
    $found = @(Get-AllPages -Uri "v1.0/users?`$filter=$([uri]::EscapeDataString($filter))&`$select=id,userPrincipalName")
    if ($found.Count -ne 1) { throw "'$name' matches $($found.Count) users. Use the full sign-in name." }
    [pscustomobject]@{ Name = $name; Id = $found[0]['id'] }
}
$people = @($people)

# 2. The group: reuse it, or plan to create it
$groups = @(Get-AllPages -Uri "v1.0/groups?`$filter=displayName eq '$GroupName'&`$select=id,securityEnabled,mailEnabled,groupTypes")
if ($groups.Count -gt 1) { throw "$($groups.Count) groups are named '$GroupName'. Rename one, or use another -GroupName." }
$groupId = $null
$memberIds = @()
if ($groups.Count -eq 1) {
    $g = $groups[0]
    if (-not $g['securityEnabled'] -or $g['mailEnabled'] -or @($g['groupTypes'] | Where-Object { $_ }).Count) {
        throw "'$GroupName' exists but isn't a plain, assigned security group. Use another -GroupName."
    }
    $groupId = $g['id']
    $memberIds = @(Get-AllPages -Uri "v1.0/groups/$groupId/members?`$select=id&`$top=999" | ForEach-Object { $_['id'] })
}
$missing = @($people | Where-Object { $memberIds -notcontains $_.Id })

Write-Host ("Group {0}: {1}" -f $GroupName, $(if ($groupId) { "exists, $($memberIds.Count) member(s)" } else { 'missing' }))
foreach ($p in $people) {
    Write-Host ("  {0,-24}{1}" -f $p.Name, $(if ($missing -contains $p) { 'to add' } else { 'already in' }))
}

if ($groupId -and -not $missing.Count) {
    Write-Host 'Nothing to change.'
    Disconnect-MgGraph | Out-Null
    return
}
if (-not $Apply) {
    Write-Host 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply.'
    Disconnect-MgGraph | Out-Null
    return
}

if (-not $groupId -and $PSCmdlet.ShouldProcess($GroupName, 'Create security group')) {
    $body = @{
        displayName     = $GroupName
        description     = 'Pilot: may use Grok (SpaceXSI) models in Microsoft 365 Copilot'
        mailEnabled     = $false
        mailNickname    = ($GroupName -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
        securityEnabled = $true
    } | ConvertTo-Json
    $groupId = (Invoke-MgGraphRequest -Method POST -Uri 'v1.0/groups' -Body $body -ContentType 'application/json' -OutputType HashTable)['id']
    Write-Host "Created: $GroupName"
}
foreach ($p in $missing) {
    # In a -WhatIf preview the group may not exist yet: ShouldProcess prints the plan and returns false
    if ($PSCmdlet.ShouldProcess($p.Name, "Add to $GroupName") -and $groupId) {
        Add-Member -GroupId $groupId -UserId $p.Id
        Write-Host "  Added: $($p.Name)"
    }
}

if (-not $WhatIfPreference) {
    Write-Host 'Next: assign this group in the SpaceXSI setting and in your Copilot spending policy.'
}
Disconnect-MgGraph | Out-Null

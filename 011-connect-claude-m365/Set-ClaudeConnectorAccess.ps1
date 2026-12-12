<#
.SYNOPSIS
    Locks down the Claude connector for Microsoft 365 after admin consent: requires assignment on both
    enterprise apps, assigns one group, and trims permissions you will never use from the grant.

.DESCRIPTION
    Preview by default: shows the current settings and exactly what would change, and changes nothing.
    Add -Apply to make the changes, and -Apply -WhatIf to see each final step without saving.

    What it can change (only if needed, so it is safe to run again):
      - With -GroupName: assigns the group to both apps, then sets "Assignment required?" to Yes on both.
        The group is assigned first, so its members never lose access in between.
      - With -RemoveScopes or -RemoveAllWriteScopes: removes those delegated permissions from the
        whole-organization grant of both apps. Add -IncludeUserGrants to trim per-user grants too.

    What it never changes: the apps themselves, other assignments, permissions you did not name, or any
    setting inside Claude. Set the write tools (Always allow, Always ask, Blocked) in Claude under
    Organization settings > Connectors.

    Important: running admin consent again adds back every permission the connector requests.
    Re-run this script with the same -RemoveScopes after any new admin consent.
    A grant is never emptied: if a trim would remove every permission, that grant is skipped.

    Needs a Global Administrator (or a role your tenant allows to manage app consent and assignments).
    Graph scopes for -Apply: Application.ReadWrite.All, AppRoleAssignment.ReadWrite.All,
    DelegatedPermissionGrant.ReadWrite.All, Group.Read.All.
    Assigning a group to an enterprise app needs Microsoft Entra ID P1 (included in Business Premium).

    From the One Admin Army video "Connect Claude to Microsoft 365: Admin Consent Done Right".
    Demo tenant: harborlane.example (fictional company used on the channel).
    Test in a lab tenant first. Run with -WhatIf before making changes.

.PARAMETER GroupName
    Security group whose members may use the connector, for example 'SG-Claude-M365'.

.PARAMETER RemoveScopes
    Delegated permissions to remove, for example ChatMessage.Send, ChannelMessage.Send, Chat.Create.

.PARAMETER RemoveAllWriteScopes
    Remove every write permission the connector requests (a read-only connector).

.PARAMETER IncludeUserGrants
    Also trim grants that individual users made for themselves.

.PARAMETER AppDisplayName
    Display names of the connector's enterprise apps.

.PARAMETER Apply
    Save the changes. Without it the script only previews.

.EXAMPLE
    .\Set-ClaudeConnectorAccess.ps1 -GroupName 'SG-Claude-M365'
    Preview only.

.EXAMPLE
    .\Set-ClaudeConnectorAccess.ps1 -GroupName 'SG-Claude-M365' -RemoveScopes ChatMessage.Send, ChannelMessage.Send, Chat.Create -Apply -WhatIf

.EXAMPLE
    .\Set-ClaudeConnectorAccess.ps1 -GroupName 'SG-Claude-M365' -RemoveScopes ChatMessage.Send, ChannelMessage.Send, Chat.Create -Apply
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$GroupName,

    [string[]]$RemoveScopes = @(),

    [switch]$RemoveAllWriteScopes,

    [switch]$IncludeUserGrants,

    [string[]]$AppDisplayName = @('M365 MCP Client for Claude', 'M365 MCP Server for Claude'),

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

# The write permissions listed in the Claude Help Center at recording time
$connectorWriteScopes = @('Mail.Send', 'Mail.ReadWrite', 'Calendars.ReadWrite', 'Files.ReadWrite.All',
    'MailboxSettings.ReadWrite', 'ChatMessage.Send', 'ChannelMessage.Send', 'Chat.Create')

$remove = @($RemoveScopes | ForEach-Object { "$_" -split '[,\s]+' } | Where-Object { $_ })
if ($RemoveAllWriteScopes) { $remove += $connectorWriteScopes }
$remove = @($remove | Sort-Object -Unique)

if (-not $GroupName -and $remove.Count -eq 0) {
    throw 'Nothing to do. Give -GroupName, -RemoveScopes or -RemoveAllWriteScopes.'
}

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Verbose 'Installing Microsoft.Graph.Authentication for the current user'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

$scopes = if ($Apply) {
    @('Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All', 'Group.Read.All')
}
else {
    @('Application.Read.All', 'DelegatedPermissionGrant.Read.All', 'Group.Read.All')
}
Connect-MgGraph -Scopes $scopes -NoWelcome

function Invoke-GraphGet {
    param([Parameter(Mandatory)][string]$Uri)
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
}

function Get-GraphAll {
    param([Parameter(Mandatory)][string]$Uri)
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-GraphGet -Uri $Uri
        foreach ($item in @($page.value)) { if ($item) { $items.Add($item) } }
        $Uri = $page.'@odata.nextLink'
    }
    $items
}

# Find both apps (each name must match exactly one enterprise app)
$apps = foreach ($name in $AppDisplayName) {
    $filter = [uri]::EscapeDataString("displayName eq '$($name.Replace("'", "''"))'")
    $found = @((Invoke-GraphGet -Uri "v1.0/servicePrincipals?`$filter=$filter&`$select=id,displayName,appRoleAssignmentRequired,appRoles").value | Where-Object { $_ })
    if ($found.Count -eq 0) { throw "Enterprise app not found: $name. A Global Administrator must consent to the Claude connector first." }
    if ($found.Count -gt 1) { throw "More than one enterprise app is called $name. Check which one Claude uses, then remove or rename the other." }
    $found[0]
}

# Find the group
$group = $null
if ($GroupName) {
    $filter = [uri]::EscapeDataString("displayName eq '$($GroupName.Replace("'", "''"))'")
    $groups = @((Invoke-GraphGet -Uri "v1.0/groups?`$filter=$filter&`$select=id,displayName,securityEnabled").value | Where-Object { $_ })
    if ($groups.Count -eq 0) { throw "Group not found: $GroupName. Create it first and add the people who may use Claude." }
    if ($groups.Count -gt 1) { throw "More than one group is called $GroupName. Rename one so the name is unique." }
    $group = $groups[0]
    if (-not $group.securityEnabled) { throw "$GroupName is not a security group. Use a security group for app assignment." }
}

# Work out the plan, one action per change
$plan = [System.Collections.Generic.List[object]]::new()
foreach ($sp in $apps) {
    Write-Output $sp.displayName
    Write-Output ("  Assignment required: {0}" -f $(if ($sp.appRoleAssignmentRequired) { 'Yes' } else { 'No' }))

    if ($group) {
        $assigned = @(Get-GraphAll -Uri "v1.0/servicePrincipals/$($sp.id)/appRoleAssignedTo" | Where-Object { $_.principalId -eq $group.id })
        if ($assigned.Count -eq 0) {
            # Apps without user roles use the default access role (all zeros)
            $roles = @($sp.appRoles | Where-Object { $_.isEnabled -and @($_.allowedMemberTypes) -contains 'User' })
            $roleId = if ($roles.Count -gt 0) { $roles[0].id } else { '00000000-0000-0000-0000-000000000000' }
            $plan.Add([pscustomobject]@{
                    Target = $sp.displayName; Text = "Assign group $($group.displayName)"; Method = 'POST'
                    Uri    = "v1.0/servicePrincipals/$($sp.id)/appRoleAssignedTo"
                    Body   = @{ principalId = $group.id; resourceId = $sp.id; appRoleId = $roleId }
                })
        }
        if (-not $sp.appRoleAssignmentRequired) {
            $plan.Add([pscustomobject]@{
                    Target = $sp.displayName; Text = 'Assignment required: No -> Yes'; Method = 'PATCH'
                    Uri    = "v1.0/servicePrincipals/$($sp.id)"
                    Body   = @{ appRoleAssignmentRequired = $true }
                })
        }
    }

    if ($remove.Count -gt 0) {
        $grants = @(Get-GraphAll -Uri "v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($sp.id)'")
        if (-not $IncludeUserGrants) { $grants = @($grants | Where-Object { $_.consentType -eq 'AllPrincipals' }) }
        foreach ($g in $grants) {
            $current = @("$($g.scope)".Split(' ', [StringSplitOptions]::RemoveEmptyEntries))
            $drop = @($current | Where-Object { $remove -contains $_ })
            if ($drop.Count -eq 0) { continue }
            $keep = @($current | Where-Object { $remove -notcontains $_ })
            $resource = (Invoke-GraphGet -Uri "v1.0/servicePrincipals/$($g.resourceId)?`$select=displayName").displayName
            $who = if ($g.consentType -eq 'AllPrincipals') { 'whole organization' } else { 'one user' }
            if ($keep.Count -eq 0) {
                Write-Warning "Skipped the $who grant to $resource on $($sp.displayName): the trim would remove every permission. Remove the app's access in Entra instead."
                continue
            }
            $plan.Add([pscustomobject]@{
                    Target = $sp.displayName
                    Text   = "Grant to $resource ($who): remove $(($drop | Sort-Object) -join ' '), keep $($keep.Count) permission(s)"
                    Method = 'PATCH'
                    Uri    = "v1.0/oauth2PermissionGrants/$($g.id)"
                    Body   = @{ scope = ($keep -join ' ') }
                })
        }
    }
}

Write-Output ''
if ($plan.Count -eq 0) {
    Write-Output 'Nothing to change. Both apps already match what you asked for.'
    return
}
Write-Output '=== Planned changes ==='
foreach ($p in $plan) { Write-Output "  $($p.Target): $($p.Text)" }

if (-not $Apply) {
    Write-Output ''
    Write-Output 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply, to make these changes.'
    return
}

$done = 0
foreach ($p in $plan) {
    if ($PSCmdlet.ShouldProcess($p.Target, $p.Text)) {
        Invoke-MgGraphRequest -Method $p.Method -Uri $p.Uri -Body ($p.Body | ConvertTo-Json -Depth 5) -ContentType 'application/json' | Out-Null
        Write-Output "Saved: $($p.Target): $($p.Text)"
        $done++
    }
}

if ($done -gt 0) {
    Write-Output ''
    Write-Output 'Done. Check with Get-ClaudeConnectorAccess.ps1. After any new admin consent, run this again.'
}

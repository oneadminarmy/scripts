<#
.SYNOPSIS
    Read-only audit of the Claude connector for Microsoft 365: who can use it, what it was granted,
    and which write permissions are in the grant.

.DESCRIPTION
    After a Global Administrator consents to the Claude connector, two enterprise apps appear in
    Microsoft Entra ID: "M365 MCP Client for Claude" and "M365 MCP Server for Claude". This script
    reports, for both apps:
      - Whether "Assignment required?" is on (if it is off, anyone in the tenant can sign in to it)
      - Which users and groups are assigned
      - Every delegated permission in the grant, with write permissions called out
      - Per-user grants that sit outside the admin grant (a tenant-wide revoke does not remove them)
    It also reports your user consent setting.

    Changes nothing in the tenant. It writes one CSV file, which -WhatIf previews instead of writing.
    To change the settings it reports on, use Set-ClaudeConnectorAccess.ps1 or the Entra admin center.

    Needs a role that can read applications and consent grants, for example Global Reader.
    Graph scopes: Application.Read.All, DelegatedPermissionGrant.Read.All, Policy.Read.All.
    Works with Microsoft Entra ID Free.

    App names and the permission set come from the Claude Help Center at recording time. If Anthropic
    renames the apps, pass the new names with -AppDisplayName.

    From the One Admin Army video "Connect Claude to Microsoft 365: Admin Consent Done Right".
    Demo tenant: harborlane.example (fictional company used on the channel).

.PARAMETER AppDisplayName
    Display names of the connector's enterprise apps.

.PARAMETER OutputPath
    Where to write the CSV. Default: ClaudeConnectorAccess-<date>.csv in the current folder.

.EXAMPLE
    .\Get-ClaudeConnectorAccess.ps1

.EXAMPLE
    .\Get-ClaudeConnectorAccess.ps1 -OutputPath .\claude-connector.csv
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$AppDisplayName = @('M365 MCP Client for Claude', 'M365 MCP Server for Claude'),

    [string]$OutputPath = (Join-Path (Get-Location) ('ClaudeConnectorAccess-{0:yyyy-MM-dd}.csv' -f (Get-Date)))
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Verbose 'Installing Microsoft.Graph.Authentication for the current user'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

Connect-MgGraph -Scopes 'Application.Read.All', 'DelegatedPermissionGrant.Read.All', 'Policy.Read.All' -NoWelcome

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

# Permissions that let the app send, change or create content
$writePattern = '\.(ReadWrite|Send|Create)(\.|$)'

# 1. User consent setting
$authz = Invoke-GraphGet -Uri 'v1.0/policies/authorizationPolicy'
if ($authz.PSObject.Properties['value']) { $authz = @($authz.value)[0] }
$grantPolicies = @($authz.defaultUserRolePermissions.permissionGrantPoliciesAssigned | Where-Object { $_ })
$consentText = if ($grantPolicies -match 'microsoft-user-default-legacy') {
    'users can consent to any app (least safe)'
}
elseif ($grantPolicies -match 'microsoft-user-default-low') {
    'verified publishers, low-risk only'
}
elseif ($grantPolicies -match 'ManagePermissionGrantsForSelf') {
    "custom policy: $(($grantPolicies -match 'ManagePermissionGrantsForSelf') -join ', ')"
}
else {
    'off, an admin approves every app'
}

# 2. The connector's enterprise apps, their assignments and their grants
$resourceNames = @{}
function Get-ResourceName {
    param([string]$Id)
    if (-not $resourceNames.ContainsKey($Id)) {
        try { $resourceNames[$Id] = (Invoke-GraphGet -Uri "v1.0/servicePrincipals/$($Id)?`$select=displayName").displayName }
        catch { $resourceNames[$Id] = "(resource not found) $Id" }
    }
    $resourceNames[$Id]
}

$rows = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[string]]::new()
$found = 0
$perUserGrants = 0

Write-Output "User consent: $consentText"
if ($grantPolicies -match 'microsoft-user-default-legacy') {
    $findings.Add('FIX: users can consent to any app. Restrict user consent before you roll out any AI connector.')
}

foreach ($name in $AppDisplayName) {
    $filter = [uri]::EscapeDataString("displayName eq '$($name.Replace("'", "''"))'")
    $sps = @((Invoke-GraphGet -Uri "v1.0/servicePrincipals?`$filter=$filter&`$select=id,displayName,appRoleAssignmentRequired,accountEnabled").value | Where-Object { $_ })

    if ($sps.Count -eq 0) {
        Write-Output ("{0,-28} not found (nobody has consented in this tenant)" -f $name)
        $rows.Add([pscustomobject]@{
                App = $name; Found = $false; AssignmentRequired = ''; Assigned = ''; Resource = ''
                ConsentType = ''; PermissionCount = 0; WritePermissions = ''; AllPermissions = ''
            })
        continue
    }
    if ($sps.Count -gt 1) {
        $findings.Add("Review: $($sps.Count) enterprise apps are called '$name'. Check which one Claude uses.")
    }

    foreach ($sp in $sps) {
        $found++
        $required = [bool]$sp.appRoleAssignmentRequired
        Write-Output ("{0,-28} Assignment required: {1}" -f $sp.displayName, $(if ($required) { 'Yes' } else { 'No' }))
        if (-not $required) {
            $findings.Add("FIX: Assignment required is No on $($sp.displayName), so anyone in the tenant can sign in to it.")
        }
        if (-not $sp.accountEnabled) {
            $findings.Add("Note: $($sp.displayName) is disabled for sign-in, so the connector cannot work.")
        }

        $assigned = @(Get-GraphAll -Uri "v1.0/servicePrincipals/$($sp.id)/appRoleAssignedTo" |
            ForEach-Object { "$($_.principalDisplayName) ($($_.principalType.ToLowerInvariant()))" } | Sort-Object -Unique)
        if ($required -and $assigned.Count -eq 0) {
            $findings.Add("Note: nobody is assigned to $($sp.displayName), so nobody can connect yet.")
        }

        $grants = @(Get-GraphAll -Uri "v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($sp.id)'")
        if ($grants.Count -eq 0) {
            $rows.Add([pscustomobject]@{
                    App = $sp.displayName; Found = $true; AssignmentRequired = $required; Assigned = ($assigned -join '; ')
                    Resource = ''; ConsentType = ''; PermissionCount = 0; WritePermissions = ''; AllPermissions = ''
                })
        }
        foreach ($g in ($grants | Group-Object { "$($_.resourceId)|$($_.consentType)" })) {
            $first = $g.Group[0]
            $scopes = @($g.Group | ForEach-Object { "$($_.scope)".Split(' ', [StringSplitOptions]::RemoveEmptyEntries) } | Sort-Object -Unique)
            $write = @($scopes | Where-Object { $_ -match $writePattern })
            $type = if ($first.consentType -eq 'AllPrincipals') { 'Whole organization' } else { "Per user ($(@($g.Group | Select-Object -ExpandProperty principalId -Unique).Count) user(s))" }
            $rows.Add([pscustomobject]@{
                    App                = $sp.displayName
                    Found              = $true
                    AssignmentRequired = $required
                    Assigned           = ($assigned -join '; ')
                    Resource           = Get-ResourceName -Id $first.resourceId
                    ConsentType        = $type
                    PermissionCount    = $scopes.Count
                    WritePermissions   = ($write -join ', ')
                    AllPermissions     = ($scopes -join ' ')
                })
            if ($first.consentType -ne 'AllPrincipals') {
                $perUserGrants += $g.Group.Count
                $findings.Add("Review: $($sp.displayName) has per-user grants. A tenant-wide revoke does not remove them.")
            }
        }
    }
}

$all = @($rows)
$granted = @($all | Where-Object { $_.Resource })

if ($found -gt 0) {
    $assignedAll = @($all | Where-Object { $_.Assigned } | ForEach-Object { $_.Assigned.Split(';') } |
        ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    Write-Output ("Assigned: {0}" -f $(if ($assignedAll) { $assignedAll -join ', ' } else { 'nobody' }))
    foreach ($r in @($granted | Where-Object { $_.ConsentType -eq 'Whole organization' })) {
        Write-Output ("Grant to {0}: whole organization, {1} permissions" -f $r.Resource, $r.PermissionCount)
        Write-Output ("Write permissions: {0}" -f $(if ($r.WritePermissions) { $r.WritePermissions } else { 'none' }))
    }
    Write-Output "Per-user grants: $perUserGrants"
}
else {
    Write-Output 'The Claude connector is not connected to this tenant. Nothing to audit yet.'
}

if ($findings.Count -gt 0) {
    Write-Output ''
    $findings | Sort-Object -Unique | ForEach-Object { Write-Output $_ }
}
elseif ($found -gt 0) {
    Write-Output ''
    Write-Output 'No findings. Re-run this every quarter and after any new admin consent.'
}

$all | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding utf8
if (-not $WhatIfPreference) { Write-Output "Full report: $OutputPath" }

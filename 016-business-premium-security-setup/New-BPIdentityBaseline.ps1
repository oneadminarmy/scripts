<#
.SYNOPSIS
    Creates the four Business Premium identity policies from the video in report-only mode.

.DESCRIPTION
    BP01  Require MFA for all users
    BP02  Block legacy authentication
    BP03  Block device code sign-in
    BP04  Require phishing-resistant MFA for admin roles

    Every policy excludes your break-glass group and is created in report-only mode, so nobody is
    blocked. Read the sign-in results for a week, then switch each policy to On in the Entra admin
    center. This script never turns a policy on.

    Preview by default. Add -Apply to create the policies, or -Apply -WhatIf to see each step.
    Safe to repeat: a policy whose name already exists is left exactly as it is.

    Before you switch BP04 on, every admin needs a passkey or another phishing-resistant method.
    Before you switch BP03 on, check the report-only results for Teams Rooms, Teams phones and
    command-line tools that sign in with a device code, and exclude those accounts.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft Entra ID P1 (included in Microsoft 365 Business Premium).
    Role: Conditional Access Administrator, plus the right to read groups.
    From the One Admin Army video "Business Premium: Every Security Setting to Turn On".

.PARAMETER BreakGlassGroupName
    The security group that holds your emergency access accounts. It must exist and have members.

.PARAMETER Apply
    Create the policies. Without it the script only shows the plan.

.EXAMPLE
    .\New-BPIdentityBaseline.ps1 -BreakGlassGroupName 'SG-BreakGlass'
    .\New-BPIdentityBaseline.ps1 -BreakGlassGroupName 'SG-BreakGlass' -Apply -WhatIf
    .\New-BPIdentityBaseline.ps1 -BreakGlassGroupName 'SG-BreakGlass' -Apply
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$BreakGlassGroupName,

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Host 'Installing Microsoft.Graph.Authentication...'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

$scopes = @('Policy.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory')
if ($Apply) { $scopes += 'Policy.ReadWrite.ConditionalAccess' }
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

# 1. The break-glass group must exist, be unique and have members, or a later mistake could lock you out
$filter = [uri]::EscapeDataString("displayName eq '$($BreakGlassGroupName.Replace("'", "''"))'")
$groups = @(Get-AllPages -Uri "v1.0/groups?`$filter=$filter&`$select=id,displayName")
if ($groups.Count -ne 1) { throw "Found $($groups.Count) groups named '$BreakGlassGroupName'. It must be exactly 1." }
$breakGlassId = $groups[0]['id']
$members = @(Get-AllPages -Uri "v1.0/groups/$breakGlassId/members?`$select=id")
if ($members.Count -eq 0) { throw "'$BreakGlassGroupName' has no members. Add your break-glass accounts first." }

# 2. Admin roles by name, so there are no hard-coded IDs
$adminRoles = @(
    'Global Administrator', 'Privileged Role Administrator', 'Privileged Authentication Administrator',
    'Security Administrator', 'Conditional Access Administrator', 'Authentication Administrator',
    'Exchange Administrator', 'SharePoint Administrator', 'User Administrator', 'Helpdesk Administrator',
    'Intune Administrator', 'Billing Administrator', 'Application Administrator', 'Cloud Application Administrator')
$roles = @(Get-AllPages -Uri 'v1.0/directoryRoleTemplates' | Where-Object { $adminRoles -contains $_['displayName'] })
$found = @($roles | ForEach-Object { $_['displayName'] })
if ($found -notcontains 'Global Administrator') { throw 'Could not read the admin roles. Check your Graph permissions.' }
$notFound = @($adminRoles | Where-Object { $found -notcontains $_ })
if ($notFound) { Write-Warning "Not found, so not covered by BP04: $($notFound -join ', ')" }
$roleIds = @($roles | ForEach-Object { $_['id'] })

# 3. The four policies. Phishing-resistant MFA is Microsoft's built-in strength ending in 0004.
$everyone = @{ includeUsers = @('All'); excludeGroups = @($breakGlassId) }
$allApps = @{ includeApplications = @('All') }
$block = @{ operator = 'OR'; builtInControls = @('block') }
$policies = @(
    @{ displayName   = 'BP01 - Require MFA for all users'
       conditions    = @{ users = $everyone; applications = $allApps; clientAppTypes = @('all') }
       grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } },
    @{ displayName   = 'BP02 - Block legacy authentication'
       conditions    = @{ users = $everyone; applications = $allApps; clientAppTypes = @('exchangeActiveSync', 'other') }
       grantControls = $block },
    @{ displayName   = 'BP03 - Block device code sign-in'
       conditions    = @{ users = $everyone; applications = $allApps; clientAppTypes = @('all')
                          authenticationFlows = @{ transferMethods = 'deviceCodeFlow' } }
       grantControls = $block },
    @{ displayName   = 'BP04 - Phishing-resistant MFA for admins'
       conditions    = @{ users = @{ includeRoles = $roleIds; excludeGroups = @($breakGlassId) }
                          applications = $allApps; clientAppTypes = @('all') }
       grantControls = @{ operator = 'OR'; authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } } }
)

$existing = @(Get-AllPages -Uri 'v1.0/identity/conditionalAccess/policies' | ForEach-Object { $_['displayName'] })
$missing = @($policies | Where-Object { $existing -notcontains $_.displayName })

Write-Host "Break-glass group: $BreakGlassGroupName, $($members.Count) member(s), excluded from all four"
foreach ($p in $policies) {
    Write-Host ('  {0,-42}{1}' -f $p.displayName, $(if ($missing -contains $p) { 'to create' } else { 'exists, left alone' }))
}

if ($missing.Count -eq 0) {
    Write-Host 'Nothing to change.'
}
elseif (-not $Apply) {
    Write-Host 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply.'
}
else {
    foreach ($p in $missing) {
        if ($PSCmdlet.ShouldProcess($p.displayName, 'Create in report-only mode')) {
            $p.state = 'enabledForReportingButNotEnforced'
            $new = Invoke-MgGraphRequest -Method POST -Uri 'v1.0/identity/conditionalAccess/policies' `
                -Body ($p | ConvertTo-Json -Depth 10) -ContentType 'application/json' -OutputType HashTable
            Write-Host "Created: $($new['displayName']) [report-only]"
        }
    }
    if (-not $WhatIfPreference) {
        # A new policy can take a minute to show in every read. Wait for three clean reads in a row,
        # so running the script again straight away does not create a second copy.
        $clean = 0
        for ($try = 1; $try -le 24 -and $clean -lt 3; $try++) {
            Start-Sleep -Seconds 5
            $now = @(Get-AllPages -Uri 'v1.0/identity/conditionalAccess/policies' | ForEach-Object { $_['displayName'] })
            $clean = if (@($policies | Where-Object { $now -notcontains $_.displayName }).Count -eq 0) { $clean + 1 } else { 0 }
        }
        if ($clean -lt 3) { Write-Warning 'The new policies are not visible everywhere yet. Wait 5 minutes before you run this again.' }
        Write-Host 'Next: watch the report-only results for a week, then switch each policy to On by hand.'
    }
}
Disconnect-MgGraph | Out-Null

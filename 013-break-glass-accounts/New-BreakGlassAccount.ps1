<#
.SYNOPSIS
    Creates cloud-only break-glass (emergency access) accounts with permanent Global Administrator.

.DESCRIPTION
    Preview is the default: the script shows what is missing and changes nothing.
    Add -Apply to make the changes. -Apply also honors -WhatIf and -Confirm.

    For each account (bg-admin-01, bg-admin-02 and so on) the script makes sure that:
      1. The account exists, cloud-only, on the tenant's initial onmicrosoft domain, so it never
         depends on federation, sync or your custom domain's DNS
      2. It is a member of your break-glass group, which every Conditional Access policy excludes
      3. It holds Global Administrator as an active, permanent assignment (not PIM eligible)
    Anything already in place is skipped, so it is safe to re-run.

    The password is long, random, set to never expire, and never shown or saved: these accounts
    sign in with a FIDO2 security key. Next step after this script: issue each account a
    Temporary Access Pass and register its security keys (see the runbook in this folder).
    An existing account that is disabled is reported, never re-enabled automatically.

    Demo tenant: harborlane.example (fictional company used on the channel).
    No licence is needed for the accounts themselves.
    Graph permissions (delegated): User.ReadWrite.All, GroupMember.ReadWrite.All,
    RoleManagement.ReadWrite.Directory, Organization.Read.All. Run it as a Global Administrator
    or Privileged Role Administrator.

.PARAMETER GroupName
    Display name of the existing security group that holds your break-glass accounts.

.PARAMETER Count
    How many accounts to have. Microsoft recommends two or more. Default 2.

.PARAMETER NamePrefix
    Start of each account name. Default 'bg-admin' gives bg-admin-01, bg-admin-02.

.PARAMETER Apply
    Make the changes. Without this switch the script only previews.

.EXAMPLE
    .\New-BreakGlassAccount.ps1 -GroupName 'SG-BreakGlass'
    .\New-BreakGlassAccount.ps1 -GroupName 'SG-BreakGlass' -Apply -WhatIf
    .\New-BreakGlassAccount.ps1 -GroupName 'SG-BreakGlass' -Apply
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [string]$GroupName,

    [ValidateRange(1, 4)]
    [int]$Count = 2,

    [ValidatePattern('^[a-z][a-z0-9-]{1,20}$')]
    [string]$NamePrefix = 'bg-admin',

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

$scopes = @('User.Read.All', 'GroupMember.Read.All', 'RoleManagement.Read.Directory', 'Organization.Read.All')
if ($Apply) { $scopes = @('User.ReadWrite.All', 'GroupMember.ReadWrite.All', 'RoleManagement.ReadWrite.Directory', 'Organization.Read.All') }
Connect-MgGraph -Scopes $scopes -NoWelcome

function Get-AllPages {
    param([string]$Uri)
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HashTable
        foreach ($i in $page['value']) { $items.Add($i) }
        $Uri = $page['@odata.nextLink']
    }
    return $items
}

function Invoke-GraphWrite {
    # A new account can take a few seconds to reach every Graph replica, so adding it to a group
    # or a role straight after creating it can fail with "not found". Those are retried, and the
    # handled errors are removed from $Error. "Already exists" means the work is done.
    param([string]$Method, [string]$Uri, [hashtable]$Body)
    $json = $Body | ConvertTo-Json -Depth 10
    for ($try = 1; $try -le 8; $try++) {
        $before = $Error.Count
        try {
            return Invoke-MgGraphRequest -Method $Method -Uri $Uri -Body $json -ContentType 'application/json' -OutputType HashTable
        }
        catch {
            $msg = "$($_.Exception.Message) $($_.ErrorDetails.Message)"
            if ($msg -match 'already exist|conflicting object|RoleAssignmentExists') {
                while ($Error.Count -gt $before) { $Error.RemoveAt(0) }
                return 'exists'
            }
            if ($try -lt 8 -and $msg -match 'NotFound|does not exist|Request_ResourceNotFound|BadRequest') {
                while ($Error.Count -gt $before) { $Error.RemoveAt(0) }
                Start-Sleep -Seconds 10
                continue
            }
            throw
        }
    }
}

function New-RandomPassword {
    # 64 characters from a cryptographic generator, with every character class Entra ID wants
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%^&*-_=+?'
    $all = -join $sets
    $bytes = New-Object byte[] 64
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $chars = for ($i = 0; $i -lt 64; $i++) {
        $set = if ($i -lt 4) { $sets[$i] } else { $all }
        $set[$bytes[$i] % $set.Length]
    }
    -join $chars
}

# Tenant's initial domain
$org = @((Get-AllPages -Uri 'v1.0/organization?$select=verifiedDomains'))[0]
$initialDomain = @($org['verifiedDomains'] | Where-Object { $_['isInitial'] })[0]['name']

# Break-glass group (must exist and be unique)
$safeName = $GroupName.Replace("'", "''")
$groups = @(Get-AllPages -Uri "v1.0/groups?`$filter=displayName eq '$safeName'&`$select=id,displayName")
if ($groups.Count -ne 1) {
    throw "Group '$GroupName' not found or not unique (found $($groups.Count)). Create it first."
}
$groupId = $groups[0]['id']
$memberIds = @(Get-AllPages -Uri "v1.0/groups/$groupId/members?`$select=id" | ForEach-Object { $_['id'] })

# Global Administrator, looked up by name
$gaId = @(Get-AllPages -Uri "v1.0/roleManagement/directory/roleDefinitions?`$filter=displayName eq 'Global Administrator'&`$select=id")[0]['id']
$gaHolders = @(Get-AllPages -Uri "v1.0/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$gaId'" |
        Where-Object { $_['directoryScopeId'] -eq '/' } | ForEach-Object { $_['principalId'] })

# Work out what is missing
$plan = foreach ($n in 1..$Count) {
    $name = '{0}-{1:00}' -f $NamePrefix, $n
    $upn = "$name@$initialDomain"
    $found = @(Get-AllPages -Uri "v1.0/users?`$filter=userPrincipalName eq '$upn'&`$select=id,accountEnabled")
    $user = if ($found.Count) { $found[0] } else { $null }
    $todo = @()
    if (-not $user) { $todo = 'Create', 'Group', 'Role' }
    else {
        if ($memberIds -notcontains $user['id']) { $todo += 'Group' }
        if ($gaHolders -notcontains $user['id']) { $todo += 'Role' }
    }
    [pscustomobject]@{
        Name     = $name
        Upn      = $upn
        Id       = if ($user) { $user['id'] } else { $null }
        Disabled = $user -and -not $user['accountEnabled']
        Todo     = $todo
    }
}
$plan = @($plan)

Write-Host ("Break-glass group: {0}. Initial domain: {1}" -f $GroupName, $initialDomain)
foreach ($p in $plan) {
    $state = if (-not $p.Id) { 'missing' } elseif ($p.Disabled) { 'exists, DISABLED' } else { 'exists' }
    $needs = if ($p.Todo.Count) { 'needs: ' + ($p.Todo -join ', ') } else { 'ready' }
    Write-Host ("  {0,-12} {1,-17} {2}" -f $p.Name, $state, $needs)
}
foreach ($p in @($plan | Where-Object Disabled)) {
    Write-Host "  Warning: $($p.Upn) is disabled. Check why before you enable it by hand." -ForegroundColor Yellow
}

$work = @($plan | Where-Object { $_.Todo.Count })
if (-not $work.Count) {
    Write-Host 'Nothing to change. Every break-glass account is in place.' -ForegroundColor Green
    Disconnect-MgGraph | Out-Null
    return
}
if (-not $Apply) {
    Write-Host 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply.' -ForegroundColor Yellow
    Disconnect-MgGraph | Out-Null
    return
}

foreach ($p in $work) {
    if ($p.Todo -contains 'Create' -and $PSCmdlet.ShouldProcess($p.Name, 'Create break-glass account')) {
        $body = @{
            accountEnabled    = $true
            displayName       = 'Emergency Access ' + $p.Name.Substring($p.Name.Length - 2)
            mailNickname      = $p.Name
            userPrincipalName = $p.Upn
            passwordPolicies  = 'DisablePasswordExpiration'
            passwordProfile   = @{ forceChangePasswordNextSignIn = $false; password = (New-RandomPassword) }
        }
        $created = Invoke-GraphWrite -Method POST -Uri 'v1.0/users' -Body $body
        if ($created -eq 'exists') { throw "$($p.Upn) already exists but was not found a moment ago. Re-run the script." }
        $p.Id = $created['id']
        Write-Host "Created: $($p.Upn)" -ForegroundColor Green
    }
    if (-not $p.Id) {
        # Not created (a -WhatIf preview, or No at the prompt): show the rest of the plan, change nothing
        if ($WhatIfPreference) {
            $null = $PSCmdlet.ShouldProcess($p.Name, "Add to $GroupName")
            $null = $PSCmdlet.ShouldProcess($p.Name, 'Assign Global Admin (permanent)')
        }
        continue
    }
    if ($p.Todo -contains 'Group' -and $PSCmdlet.ShouldProcess($p.Name, "Add to $GroupName")) {
        $null = Invoke-GraphWrite -Method POST -Uri "v1.0/groups/$groupId/members/`$ref" `
            -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$($p.Id)" }
        Write-Host "  Added to $GroupName"
    }
    if ($p.Todo -contains 'Role' -and $PSCmdlet.ShouldProcess($p.Name, 'Assign Global Admin (permanent)')) {
        $null = Invoke-GraphWrite -Method POST -Uri 'v1.0/roleManagement/directory/roleAssignments' `
            -Body @{ principalId = $p.Id; roleDefinitionId = $gaId; directoryScopeId = '/' }
        Write-Host '  Assigned Global Administrator (active, permanent)'
    }
}

Write-Host "`nNext: issue each account a Temporary Access Pass, register two FIDO2 keys, store them apart."
Disconnect-MgGraph | Out-Null

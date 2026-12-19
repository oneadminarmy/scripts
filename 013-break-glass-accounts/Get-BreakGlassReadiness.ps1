<#
.SYNOPSIS
    Checks your break-glass (emergency access) accounts against Microsoft's guidance. Read-only.

.DESCRIPTION
    Reads every member of your break-glass group and checks each account:
      - Enabled, so it works on the day you need it
      - Cloud-only, on the tenant's initial onmicrosoft domain (not synced, not federated)
      - Global Administrator assigned as active and permanent, not PIM eligible
      - A passkey (FIDO2 security key) registered, which satisfies mandatory MFA
      - No phone, email or authenticator app registered (break-glass accounts belong to nobody,
        so nothing that sits on one person's phone or in one person's inbox)
      - Excluded from every enforced Conditional Access policy (report-only policies don't block
        sign-in, so they don't need the exclusion)
      - Signed in within the last 90 days, which shows the quarterly test actually happened
    It also checks that the group holds at least two accounts.

    Nothing is changed. -CsvPath writes the results to a file, and -AlertQueryPath writes a
    ready-to-paste Azure Monitor alert query with these accounts' object IDs filled in.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft Entra ID P1 or P2 for last sign-in data (Business Premium includes P1).
    Graph permissions (delegated): GroupMember.Read.All, User.Read.All, AuditLog.Read.All,
    RoleManagement.Read.Directory, Policy.Read.All, Organization.Read.All.

.PARAMETER GroupName
    Display name of the security group that holds your break-glass accounts.

.PARAMETER TestDays
    Warn when an account has not signed in for this many days. Default 90.

.PARAMETER CsvPath
    Optional. Write one row per account to this CSV file.

.PARAMETER AlertQueryPath
    Optional. Write a KQL alert query for these accounts to this file.

.EXAMPLE
    .\Get-BreakGlassReadiness.ps1 -GroupName 'SG-BreakGlass'
    .\Get-BreakGlassReadiness.ps1 -GroupName 'SG-BreakGlass' -CsvPath .\BreakGlass.csv
    .\Get-BreakGlassReadiness.ps1 -GroupName 'SG-BreakGlass' -AlertQueryPath .\BreakGlass-Alert.kql
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$GroupName,

    [ValidateRange(1, 365)]
    [int]$TestDays = 90,

    [string]$CsvPath,

    [string]$AlertQueryPath
)

$ErrorActionPreference = 'Stop'

foreach ($m in @('Microsoft.Graph.Authentication')) {
    if (-not (Get-Module -ListAvailable -Name $m)) {
        Write-Host "Installing $m..."
        Install-Module -Name $m -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
    }
    Import-Module -Name $m
}

Connect-MgGraph -Scopes 'GroupMember.Read.All', 'User.Read.All', 'AuditLog.Read.All',
    'RoleManagement.Read.Directory', 'Policy.Read.All', 'Organization.Read.All' -NoWelcome

function Get-GraphObject {
    param([string]$Uri)
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HashTable
}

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

function Invoke-OptionalRead {
    # For reads that need a licence or permission some tenants don't have (PIM schedules,
    # sign-in activity). Returns $null instead of failing, and leaves no handled error in $Error.
    param([string]$Uri, [switch]$Single)
    $before = $Error.Count
    try {
        if ($Single) { return Get-GraphObject -Uri $Uri }
        return Get-AllPages -Uri $Uri
    }
    catch {
        while ($Error.Count -gt $before) { $Error.RemoveAt(0) }
        return $null
    }
}

# Tenant's initial domain (the onmicrosoft one, which never depends on federation or DNS)
$org = @((Get-GraphObject -Uri 'v1.0/organization?$select=verifiedDomains')['value'])[0]
$initialDomain = @($org['verifiedDomains'] | Where-Object { $_['isInitial'] })[0]['name']

# Break-glass group (must exist and be unique)
$safeName = $GroupName.Replace("'", "''")
$groups = @(Get-AllPages -Uri "v1.0/groups?`$filter=displayName eq '$safeName'&`$select=id,displayName")
if ($groups.Count -ne 1) { throw "Group '$GroupName' not found or not unique (found $($groups.Count))." }
$groupId = $groups[0]['id']

$memberIds = @(Get-AllPages -Uri "v1.0/groups/$groupId/members/microsoft.graph.user?`$select=id" |
        ForEach-Object { $_['id'] })

# Global Administrator role definition, looked up by name
$gaId = @(Get-AllPages -Uri "v1.0/roleManagement/directory/roleDefinitions?`$filter=displayName eq 'Global Administrator'&`$select=id")[0]['id']

# Enforced Conditional Access policies (report-only and off don't block sign-in)
$policies = @(Get-AllPages -Uri 'v1.0/identity/conditionalAccess/policies' |
        Where-Object { $_['state'] -eq 'enabled' })

Write-Host ("Break-glass group: {0}, {1} account(s) (want 2 or more)" -f $GroupName, $memberIds.Count)
Write-Host ("Enforced Conditional Access policies: {0}" -f $policies.Count)

$checks = [System.Collections.Generic.List[object]]::new()
function Add-Check([string]$Result, [string]$Text) {
    $checks.Add([pscustomobject]@{ Result = $Result; Text = $Text })
}

$now = Get-Date
$results = foreach ($id in $memberIds) {
    $checks.Clear()
    $select = 'id,userPrincipalName,accountEnabled,onPremisesSyncEnabled'
    $u = Invoke-OptionalRead -Single -Uri "v1.0/users/$id`?`$select=$select,signInActivity"
    $hasSignInData = [bool]$u
    if (-not $u) { $u = Get-GraphObject -Uri "v1.0/users/$id`?`$select=$select" }   # no P1: no sign-in data
    $upn = [string]$u['userPrincipalName']

    # 1. Enabled
    if ($u['accountEnabled']) { Add-Check 'PASS' 'Enabled' } else { Add-Check 'FAIL' 'Account is disabled' }

    # 2. Cloud-only on the initial domain
    $cloudOnly = -not $u['onPremisesSyncEnabled']
    $onInitial = $upn.EndsWith("@$initialDomain", [StringComparison]::OrdinalIgnoreCase)
    if ($cloudOnly -and $onInitial) { Add-Check 'PASS' 'Cloud-only, on the initial domain' }
    elseif (-not $cloudOnly) { Add-Check 'FAIL' 'Synced from on-premises: make it cloud-only' }
    else { Add-Check 'FAIL' 'Not on the initial onmicrosoft domain' }

    # 3. Global Administrator: active and permanent, not just eligible
    $active = @(Get-AllPages -Uri "v1.0/roleManagement/directory/roleAssignments?`$filter=principalId eq '$id'" |
            Where-Object { $_['roleDefinitionId'] -eq $gaId -and $_['directoryScopeId'] -eq '/' })
    $schedules = @(Invoke-OptionalRead -Uri "v1.0/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=principalId eq '$id'")
    $eligible = @(Invoke-OptionalRead -Uri "v1.0/roleManagement/directory/roleEligibilityScheduleInstances?`$filter=principalId eq '$id'")
    $timeBound = @($schedules | Where-Object { $_ -and $_['roleDefinitionId'] -eq $gaId -and $_['endDateTime'] })
    $isEligible = @($eligible | Where-Object { $_ -and $_['roleDefinitionId'] -eq $gaId }).Count -gt 0
    if ($active.Count -and -not $timeBound.Count) { Add-Check 'PASS' 'Global Administrator, active and permanent' }
    elseif ($active.Count) { Add-Check 'FAIL' 'Global Administrator expires: make it permanent' }
    elseif ($isEligible) { Add-Check 'FAIL' 'Global Administrator is only PIM eligible' }
    else { Add-Check 'FAIL' 'Global Administrator: not assigned' }

    # 4 and 5. Registered methods (registration data can lag by a day)
    $reg = @(Invoke-OptionalRead -Uri "v1.0/reports/authenticationMethods/userRegistrationDetails?`$filter=id eq '$id'")
    $methods = @($reg | Where-Object { $_ } | ForEach-Object { $_['methodsRegistered'] } | Where-Object { $_ })
    $keys = @($methods | Where-Object { $_ -like 'fido2*' -or $_ -eq 'passKeyDeviceBound' })
    if ($keys.Count) { Add-Check 'PASS' 'Passkey (FIDO2 key) registered' }
    else { Add-Check 'FAIL' 'No passkey or FIDO2 key registered' }
    $personal = @($methods | Where-Object { $_ -match 'Phone|email|microsoftAuthenticator' })
    if ($personal.Count) { Add-Check 'WARN' ('Personal methods: ' + ($personal -join ', ')) }

    # 6. Conditional Access exclusions (the group, or the account itself)
    $missing = @($policies | Where-Object {
            $users = $_['conditions']['users']
            (@($users['excludeGroups']) -notcontains $groupId) -and (@($users['excludeUsers']) -notcontains $id)
        })
    if ($missing.Count -eq 0) { Add-Check 'PASS' 'Excluded from every enforced CA policy' }
    else { Add-Check 'FAIL' ("Not excluded from {0} enforced CA policy(s)" -f $missing.Count) }

    # 7. Last sign-in (the 90-day test)
    $activity = $u['signInActivity']
    $last = if ($activity) { $activity['lastSuccessfulSignInDateTime'] } else { $null }
    if (-not $last -and $activity) { $last = $activity['lastSignInDateTime'] }
    if (-not $hasSignInData) { Add-Check 'WARN' 'No sign-in data (needs Entra ID P1)' }
    elseif (-not $last) { Add-Check 'WARN' 'Never signed in: run the test sign-in' }
    else {
        $age = [int]($now - [datetime]$last).TotalDays
        if ($age -gt $TestDays) { Add-Check 'WARN' ("Last sign-in {0} days ago: test is overdue" -f $age) }
        else { Add-Check 'PASS' ("Signed in {0} days ago" -f $age) }
    }

    Write-Host ''
    Write-Host $upn
    foreach ($c in $checks) { Write-Host ("  {0}  {1}" -f $c.Result, $c.Text) }

    [pscustomobject]@{
        UserPrincipalName = $upn
        Id                = $id
        Ready             = -not ($checks | Where-Object Result -eq 'FAIL')
        Failures          = (@($checks | Where-Object Result -eq 'FAIL' | ForEach-Object { $_.Text }) -join '; ')
        Warnings          = (@($checks | Where-Object Result -eq 'WARN' | ForEach-Object { $_.Text }) -join '; ')
        MissingFromCA     = (@($missing | ForEach-Object { $_['displayName'] }) -join '; ')
        LastSignIn        = $last
    }
}
$results = @($results)

$ready = @($results | Where-Object Ready).Count
Write-Host ''
if ($memberIds.Count -lt 2) { Write-Host 'FAIL  Fewer than 2 break-glass accounts in the group' }
Write-Host ("Ready: {0} of {1} account(s). Report only: nothing was changed." -f $ready, $results.Count)

if ($CsvPath -and $PSCmdlet.ShouldProcess($CsvPath, 'Write readiness CSV')) {
    $results | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "CSV written: $CsvPath"
}

if ($AlertQueryPath -and $results.Count -and $PSCmdlet.ShouldProcess($AlertQueryPath, 'Write alert query')) {
    $ids = ($results | ForEach-Object { '"' + $_.Id + '"' }) -join ', '
    @(
        '// Fires on any sign-in attempt by a break-glass account. Azure Monitor alert rule:'
        '// custom log search, severity 0 (Critical), threshold: number of results greater than 0.'
        "let BreakGlassIds = dynamic([$ids]);"
        'union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs'
        '| where UserId in (BreakGlassIds)'
        '| project TimeGenerated, UserPrincipalName, UserId, IPAddress, ResultType, ResultDescription, AppDisplayName'
    ) | Set-Content -Path $AlertQueryPath -Encoding UTF8
    Write-Host "Alert query written: $AlertQueryPath"
}

Disconnect-MgGraph | Out-Null

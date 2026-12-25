<#
.SYNOPSIS
    Sizes the January 21, 2027 change to Grok in Microsoft 365 Copilot for your tenant. Read-only.

.DESCRIPTION
    Microsoft added a SpaceXSI (Grok) setting under "AI providers operating as Microsoft subprocessors"
    in the Microsoft 365 admin center. For eligible tenants that never configured it, Microsoft sets it
    to "All users" on January 21, 2027. This script gives you the facts for that decision:

      - Days left, and what the default should be for your tenant's country (EU and EFTA stay off)
      - Copilot SKUs in the tenant, and how many users hold a Copilot licence
      - Who can change the setting: Global Administrators and AI Administrators (active assignments
        only, so people who are eligible through PIM are not counted)
      - The pilot group, if it exists: its users (nested groups included) and how many have a licence

    It does NOT read the SpaceXSI setting or your usage-based billing policies. No documented Microsoft
    Graph endpoint for either was found when this was written, so check both in the admin center:
      Copilot > Settings > View all > AI providers operating as Microsoft subprocessors > SpaceXSI
      Copilot > Cost Management > Configuration

    The country check uses the country on your tenant's organization profile. It is a guide, not proof
    of your EU Data Boundary status. US Government tenants are not covered: Microsoft says GCC federal
    customers, GCC High and DoD are not eligible.

    Copilot licences are found by service plan name (-CopilotPlanName). The SKU names are printed so
    you can check that nothing is missing. Dates are from Microsoft's documentation at the time of
    writing: check message MC1595002 in your own message center.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Works with Microsoft Entra ID Free.
    Graph permissions (delegated): Organization.Read.All, User.Read.All, GroupMember.Read.All,
    RoleManagement.Read.Directory.

.PARAMETER GroupName
    The pilot security group to check. Default: SG-Grok-Pilot. It does not have to exist yet.

.PARAMETER CopilotPlanName
    Service plan that marks a paid Copilot licence. Default: M365_COPILOT_APPS.

.PARAMETER CsvPath
    Optional. Write one row per Copilot-licensed user to this CSV file.

.EXAMPLE
    .\Get-GrokExposure.ps1

.EXAMPLE
    .\Get-GrokExposure.ps1 -GroupName 'SG-Grok-Pilot' -CsvPath .\copilot-users.csv
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$GroupName = 'SG-Grok-Pilot',

    [string]$CopilotPlanName = 'M365_COPILOT_APPS',

    [string]$CsvPath
)

$ErrorActionPreference = 'Stop'

foreach ($m in @('Microsoft.Graph.Authentication')) {
    if (-not (Get-Module -ListAvailable -Name $m)) {
        Write-Host "Installing $m..."
        Install-Module -Name $m -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
    }
    Import-Module -Name $m
}

Connect-MgGraph -Scopes 'Organization.Read.All', 'User.Read.All', 'GroupMember.Read.All',
    'RoleManagement.Read.Directory' -NoWelcome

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

# 1. Date and region
$deadline = [datetime]::new(2027, 1, 21, 0, 0, 0, [DateTimeKind]::Utc)
$daysLeft = [math]::Max(0, ($deadline - (Get-Date).ToUniversalTime().Date).Days)
$euEfta = 'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE', 'IT', 'LV',
    'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE', 'IS', 'LI', 'NO', 'CH'
$org = @(Get-AllPages -Uri 'v1.0/organization?$select=id,countryLetterCode')[0]
$country = "$($org['countryLetterCode'])".ToUpperInvariant()
$default = if (-not $country) { 'unknown (no country on the tenant)' }
elseif ($euEfta -contains $country) { 'should stay off (EU/EFTA)' }
else { 'All users' }

# 2. Copilot licences: SKUs that include the plan, then users who hold one with the plan switched on
$skus = @{}
foreach ($s in (Get-AllPages -Uri 'v1.0/subscribedSkus')) {
    $plan = @($s['servicePlans'] | Where-Object { $_['servicePlanName'] -eq $CopilotPlanName })[0]
    if ($plan) { $skus["$($s['skuId'])"] = @{ Name = $s['skuPartNumber']; PlanId = "$($plan['servicePlanId'])" } }
}
$licensed = @{}
if ($skus.Count) {
    foreach ($u in (Get-AllPages -Uri 'v1.0/users?$select=id,displayName,userPrincipalName,accountEnabled,assignedLicenses&$top=999')) {
        foreach ($l in @($u['assignedLicenses'])) {
            if (-not $l) { continue }
            $sku = $skus["$($l['skuId'])"]
            if ($sku -and @($l['disabledPlans']) -notcontains $sku.PlanId) { $licensed[$u['id']] = $u; break }
        }
    }
}

# 3. Who can change the setting (active, tenant-wide role assignments)
$admins = @{}
foreach ($role in 'Global Administrator', 'AI Administrator') {
    $def = @(Get-AllPages -Uri "v1.0/roleManagement/directory/roleDefinitions?`$filter=displayName eq '$role'&`$select=id")[0]
    $admins[$role] = if ($def) {
        @(Get-AllPages -Uri "v1.0/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$($def['id'])'" |
                Where-Object { $_['directoryScopeId'] -eq '/' }).Count
    }
    else { 0 }
}

# 4. Pilot group, nested members included
$safeName = $GroupName.Replace("'", "''")
$groups = @(Get-AllPages -Uri "v1.0/groups?`$filter=displayName eq '$safeName'&`$select=id,securityEnabled")
$inPilot = @{}
$groupText = switch ($groups.Count) {
    0 { 'not created yet' }
    1 {
        foreach ($p in (Get-AllPages -Uri "v1.0/groups/$($groups[0]['id'])/transitiveMembers/microsoft.graph.user?`$select=id&`$top=999")) {
            $inPilot[$p['id']] = $true
        }
        $withLicence = @($inPilot.Keys | Where-Object { $licensed.ContainsKey($_) }).Count
        $kind = if ($groups[0]['securityEnabled']) { '' } else { ', NOT a security group' }
        "$($inPilot.Count) user(s), $withLicence with Copilot$kind"
    }
    default { "$($groups.Count) groups share this name: rename one" }
}

$skuText = if ($skus.Count) { (@($skus.Values | ForEach-Object { $_.Name }) | Sort-Object) -join ', ' } else { "none with $CopilotPlanName" }
$f = '{0,-31}{1}'
Write-Host ($f -f 'Days until January 21, 2027:', $daysLeft)
Write-Host ($f -f 'Default if you never choose:', $default)
Write-Host ($f -f 'Copilot SKUs found:', $skuText)
Write-Host ($f -f 'Users with a Copilot licence:', $licensed.Count)
Write-Host ($f -f 'Global Administrators:', $admins['Global Administrator'])
Write-Host ($f -f 'AI Administrators:', $admins['AI Administrator'])
Write-Host ($f -f "$($GroupName):", $groupText)
Write-Host 'Not readable here: the SpaceXSI setting and billing policies.'
Write-Host 'Report only: nothing was changed.'

if ($CsvPath -and $PSCmdlet.ShouldProcess($CsvPath, 'Write Copilot user CSV')) {
    $licensed.Values | ForEach-Object {
        [pscustomobject]@{
            UserPrincipalName = $_['userPrincipalName']
            DisplayName       = $_['displayName']
            AccountEnabled    = $_['accountEnabled']
            InPilotGroup      = $inPilot.ContainsKey($_['id'])
        }
    } | Sort-Object UserPrincipalName | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "CSV written: $CsvPath"
}

Disconnect-MgGraph | Out-Null

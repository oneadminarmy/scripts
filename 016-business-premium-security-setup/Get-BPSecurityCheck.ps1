<#
.SYNOPSIS
    Read-only check of the 14 Microsoft 365 Business Premium security settings from the video.

.DESCRIPTION
    Reads your tenant and prints one line per setting:
      PASS   the setting is on
      FIX    the setting is off, missing, or only in report-only mode
      CHECK  the script could not read it, so look in the portal
    It changes nothing. Run it before you start, keep the CSV, and run it again when you are done.

    Identity: MFA for everyone, legacy sign-in blocked, device code sign-in blocked,
              phishing-resistant MFA for admins, user consent to apps limited
    Email:    Standard or Strict preset on, external auto-forwarding off, DKIM on, audit log on
    Devices:  Windows compliance policy assigned, devices without a policy marked not compliant,
              Windows LAPS on in Entra ID, Defender onboarding policy, attack surface reduction policy

    A Conditional Access policy only counts when it is On. Report-only policies show as FIX, because
    they protect nobody yet. A PASS means the setting exists. It does not prove that every user or
    device is covered, so read your own exclusions too. Security defaults count as a PASS for MFA and
    legacy sign-in.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft 365 Business Premium. Role: Global Reader.
    From the One Admin Army video "Business Premium: Every Security Setting to Turn On".

.PARAMETER CsvPath
    Optional. Save every result, with the detail and how to fix it, as CSV.

.PARAMETER SkipExchange
    Skip the four email checks, for example when you have no Exchange role. They show as CHECK.

.EXAMPLE
    .\Get-BPSecurityCheck.ps1

.EXAMPLE
    .\Get-BPSecurityCheck.ps1 -CsvPath .\bp-before.csv
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$CsvPath,
    [switch]$SkipExchange
)

$ErrorActionPreference = 'Stop'

$modules = @('Microsoft.Graph.Authentication')
if (-not $SkipExchange) { $modules += 'ExchangeOnlineManagement' }
foreach ($m in $modules) {
    if (-not (Get-Module -ListAvailable -Name $m)) {
        Write-Host "Installing $m..."
        Install-Module -Name $m -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
    }
}

# Exchange first: loading its sign-in library before Graph avoids a known module conflict
if (-not $SkipExchange) {
    Import-Module ExchangeOnlineManagement
    Connect-ExchangeOnline -ShowBanner:$false
}
Import-Module Microsoft.Graph.Authentication
Connect-MgGraph -NoWelcome -Scopes @(
    'Policy.Read.All', 'Policy.Read.DeviceConfiguration', 'RoleManagement.Read.Directory',
    'DeviceManagementConfiguration.Read.All', 'SecurityEvents.Read.All')

$results = [System.Collections.Generic.List[object]]::new()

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

function Test-Setting {
    # Runs one check. The block returns @{ Pass = $true or $false; Detail = '...' }.
    # A setting we cannot read becomes CHECK, never a false PASS or FIX.
    param([string]$Area, [string]$Name, [string]$Fix, [scriptblock]$Test)
    $errorsBefore = $Error.Count
    try {
        $r = & $Test
        $status = if ($r.Pass) { 'PASS' } else { 'FIX' }
        $detail = $r.Detail
    }
    catch {
        $status = 'CHECK'
        $detail = 'Could not read this setting: ' + (($_.Exception.Message -split "`n")[0])
        while ($Error.Count -gt $errorsBefore) { $Error.RemoveAt(0) }
    }
    $results.Add([pscustomobject]@{
        Status = $status; Area = $Area; Setting = $Name; Detail = $detail
        HowToFix = $(if ($status -eq 'PASS') { '' } else { $Fix })
    })
}

function Get-PolicyState {
    # Turns a list of matching Conditional Access policies into a result
    param([object[]]$Match)
    $on = @($Match | Where-Object { $_['state'] -eq 'enabled' }).Count
    $report = @($Match | Where-Object { $_['state'] -eq 'enabledForReportingButNotEnforced' }).Count
    @{ Pass = ($on -gt 0); Detail = "Matching policies: $on on, $report report-only" }
}

# ---------- Identity ----------
$ca = @()
$defaultsOn = $false
$caError = $null
$errorsAtStart = $Error.Count
try {
    $ca = @(Get-AllPages -Uri 'v1.0/identity/conditionalAccess/policies')
    $defaultsOn = [bool](Invoke-MgGraphRequest -Method GET -OutputType HashTable `
            -Uri 'v1.0/policies/identitySecurityDefaultsEnforcementPolicy')['isEnabled']
}
catch {
    $caError = $_.Exception.Message
    while ($Error.Count -gt $errorsAtStart) { $Error.RemoveAt(0) }
}
$forAllUsers = @($ca | Where-Object { @($_['conditions']['users']['includeUsers']) -contains 'All' })
$forAllApps = @($forAllUsers | Where-Object { @($_['conditions']['applications']['includeApplications']) -contains 'All' })

Test-Setting 'Identity' 'MFA for all users' 'Conditional Access: All users, All resources, require MFA.' {
    if ($caError) { throw $caError }
    if ($defaultsOn) { return @{ Pass = $true; Detail = 'Security defaults are on' } }
    Get-PolicyState @($forAllApps | Where-Object {
            $g = $_['grantControls']
            $g -and ((@($g['builtInControls']) -contains 'mfa') -or $g['authenticationStrength'])
        })
}

Test-Setting 'Identity' 'Legacy sign-in blocked' 'Conditional Access: block Exchange ActiveSync and other clients.' {
    if ($caError) { throw $caError }
    if ($defaultsOn) { return @{ Pass = $true; Detail = 'Security defaults are on' } }
    Get-PolicyState @($forAllApps | Where-Object {
            (@($_['conditions']['clientAppTypes']) -contains 'other') -and
            $_['grantControls'] -and (@($_['grantControls']['builtInControls']) -contains 'block')
        })
}

Test-Setting 'Identity' 'Device code sign-in blocked' 'Conditional Access: block the device code authentication flow.' {
    if ($caError) { throw $caError }
    Get-PolicyState @($forAllApps | Where-Object {
            $flow = $_['conditions']['authenticationFlows']
            $flow -and ("$($flow['transferMethods'])" -match 'deviceCodeFlow') -and
            $_['grantControls'] -and (@($_['grantControls']['builtInControls']) -contains 'block')
        })
}

Test-Setting 'Identity' 'Phishing-resistant MFA, admins' 'Conditional Access: admin roles, phishing-resistant MFA strength.' {
    if ($caError) { throw $caError }
    $ga = @(Get-AllPages -Uri 'v1.0/directoryRoleTemplates' | Where-Object { $_['displayName'] -eq 'Global Administrator' })[0]['id']
    Get-PolicyState @($ca | Where-Object {
            $s = if ($_['grantControls']) { $_['grantControls']['authenticationStrength'] }
            $s -and ($s['id'] -eq '00000000-0000-0000-0000-000000000004') -and
            ((@($_['conditions']['users']['includeRoles']) -contains $ga) -or
             (@($_['conditions']['users']['includeUsers']) -contains 'All'))
        })
}

Test-Setting 'Identity' 'User consent to apps limited' 'Entra admin center > Enterprise apps > Consent and permissions.' {
    $p = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/policies/authorizationPolicy' -OutputType HashTable
    $assigned = @($p['defaultUserRolePermissions']['permissionGrantPoliciesAssigned'] | Where-Object { $_ })
    @{ Pass   = -not ($assigned -match 'microsoft-user-default-legacy')
       Detail = "Consent policies: $(if ($assigned) { $assigned -join ', ' } else { 'none, users cannot consent' })" }
}

# ---------- Email ----------
# Exchange commands ignore $ErrorActionPreference, so each one says -ErrorAction Stop.
# Without it, a setting we could not read would show as FIX instead of CHECK.
Test-Setting 'Email' 'Standard or Strict preset on' 'Defender portal > Policies > Preset security policies.' {
    if ($SkipExchange) { throw 'Skipped with -SkipExchange' }
    $eop = @(Get-EOPProtectionPolicyRule -ErrorAction Stop | Where-Object { $_.State -eq 'Enabled' })
    $atp = @(Get-ATPProtectionPolicyRule -ErrorAction Stop | Where-Object { $_.State -eq 'Enabled' })
    @{ Pass   = ($eop.Count -gt 0 -and $atp.Count -gt 0)
       Detail = "Enabled preset rules: $($eop.Count) email protection, $($atp.Count) Defender for Office 365" }
}

Test-Setting 'Email' 'External auto-forwarding off' 'Set-BPEmailQuickWins.ps1, or the outbound anti-spam policy.' {
    if ($SkipExchange) { throw 'Skipped with -SkipExchange' }
    $modes = @(Get-HostedOutboundSpamFilterPolicy -ErrorAction Stop | ForEach-Object { "$($_.Name): $($_.AutoForwardingMode)" })
    $default = @(Get-HostedOutboundSpamFilterPolicy -ErrorAction Stop | Where-Object { $_.IsDefault })[0]
    @{ Pass = ("$($default.AutoForwardingMode)" -eq 'Off'); Detail = $modes -join '; ' }
}

Test-Setting 'Email' 'DKIM signing on' 'Publish two CNAME records, then Set-BPEmailQuickWins.ps1.' {
    if ($SkipExchange) { throw 'Skipped with -SkipExchange' }
    $custom = @(Get-AcceptedDomain -ErrorAction Stop | Where-Object { "$($_.DomainName)" -notmatch '\.onmicrosoft\.' } | ForEach-Object { "$($_.DomainName)" })
    $signed = @(Get-DkimSigningConfig -ErrorAction Stop | Where-Object { $_.Enabled } | ForEach-Object { "$($_.Domain)" })
    $missing = @($custom | Where-Object { $signed -notcontains $_ })
    @{ Pass   = ($missing.Count -eq 0)
       Detail = "Custom domains: $($custom.Count). Without DKIM: $(if ($missing) { $missing -join ', ' } else { 'none' })" }
}

Test-Setting 'Email' 'Unified audit log on' 'Set-BPEmailQuickWins.ps1, or Purview portal > Audit.' {
    if ($SkipExchange) { throw 'Skipped with -SkipExchange' }
    $on = [bool](Get-AdminAuditLogConfig -ErrorAction Stop).UnifiedAuditLogIngestionEnabled
    @{ Pass = $on; Detail = "UnifiedAuditLogIngestionEnabled: $on" }
}

# ---------- Devices ----------
Test-Setting 'Devices' 'Windows compliance policy' 'Intune > Devices > Compliance: create and assign a Windows policy.' {
    $win = @(Get-AllPages -Uri 'v1.0/deviceManagement/deviceCompliancePolicies?$expand=assignments' |
            Where-Object { $_['@odata.type'] -eq '#microsoft.graph.windows10CompliancePolicy' })
    $assigned = @($win | Where-Object { @($_['assignments'] | Where-Object { $_ }).Count -gt 0 })
    @{ Pass = ($assigned.Count -gt 0); Detail = "Windows policies: $($win.Count), assigned: $($assigned.Count)" }
}

Test-Setting 'Devices' 'No policy means not compliant' 'Intune > Endpoint security > Device compliance > Compliance policy settings.' {
    $s = (Invoke-MgGraphRequest -Method GET -Uri 'v1.0/deviceManagement?$select=settings' -OutputType HashTable)['settings']
    if ($null -eq $s) { throw 'Intune returned no settings' }
    @{ Pass = [bool]$s['secureByDefault']; Detail = "Devices with no policy count as: $(if ($s['secureByDefault']) { 'Not compliant' } else { 'Compliant' })" }
}

Test-Setting 'Devices' 'Windows LAPS on in Entra ID' 'Entra admin center > Devices > Device settings > enable LAPS.' {
    $p = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/policies/deviceRegistrationPolicy' -OutputType HashTable
    $on = [bool]($p['localAdminPassword'] -and $p['localAdminPassword']['isEnabled'])
    @{ Pass = $on; Detail = "LAPS enabled in Entra ID: $on (you still need the Intune LAPS policy)" }
}

$endpoint = @()
$endpointError = $null
$errorsAtStart = $Error.Count
try { $endpoint = @(Get-AllPages -Uri 'beta/deviceManagement/configurationPolicies?$select=id,name,isAssigned,templateReference') }
catch {
    $endpointError = $_.Exception.Message
    while ($Error.Count -gt $errorsAtStart) { $Error.RemoveAt(0) }
}
$families = [ordered]@{
    'Defender onboarding policy'   = 'endpointSecurityEndpointDetectionAndResponse'
    'Attack surface reduction'     = 'endpointSecurityAttackSurfaceReduction'
}
foreach ($f in $families.GetEnumerator()) {
    Test-Setting 'Devices' $f.Key "Intune > Endpoint security > create and assign the policy." {
        if ($endpointError) { throw $endpointError }
        $all = @($endpoint | Where-Object { $_['templateReference'] -and $_['templateReference']['templateFamily'] -eq $f.Value })
        $assigned = @($all | Where-Object { $_['isAssigned'] })
        @{ Pass = ($assigned.Count -gt 0); Detail = "Policies: $($all.Count), assigned: $($assigned.Count)" }
    }
}

# ---------- Report ----------
$count = @{ PASS = 0; FIX = 0; CHECK = 0 }
foreach ($r in $results) { $count[$r.Status]++ }
Write-Output ("{0} settings: {1} PASS, {2} FIX, {3} CHECK" -f $results.Count, $count.PASS, $count.FIX, $count.CHECK)
foreach ($r in $results) { Write-Output ('{0,-6}{1,-10}{2}' -f $r.Status, $r.Area, $r.Setting) }

$errorsAtStart = $Error.Count
try {
    $score = @((Invoke-MgGraphRequest -Method GET -Uri 'v1.0/security/secureScores?$top=1' -OutputType HashTable)['value'])[0]
    if ($score -and $score['maxScore']) {
        Write-Output ('Secure Score: {0:N0} of {1:N0}' -f $score['currentScore'], $score['maxScore'])
    }
}
catch { while ($Error.Count -gt $errorsAtStart) { $Error.RemoveAt(0) } }

if ($CsvPath -and $PSCmdlet.ShouldProcess($CsvPath, 'Save results as CSV')) {
    $results | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding utf8
    Write-Output "Saved: $CsvPath"
}
Write-Output 'Read-only: nothing in the tenant was changed.'

if (-not $SkipExchange) { Disconnect-ExchangeOnline -Confirm:$false }
Disconnect-MgGraph | Out-Null

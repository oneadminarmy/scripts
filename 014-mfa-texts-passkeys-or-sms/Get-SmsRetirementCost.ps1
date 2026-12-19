<#
.SYNOPSIS
    Sizes the Microsoft-provided SMS and voice MFA retirement for your tenant, and estimates what
    paid texts would cost. Read-only.

.DESCRIPTION
    Microsoft-provided SMS and voice authentication retires on February 1, 2027 for most users
    (July 1, 2027 for Global Administrators and external users). After that, keeping texts means
    contracting a telephony provider yourself, and paying for every message. This script gives you
    the numbers for that decision:

      - Whether the temporary passkey migration opt-out is set, and the registration campaign state
      - Users whose only registered MFA method is a phone (they need a new method, or paid texts)
      - Of those, Global Administrators and guests, who get the later date (internal guests stay
        on February 1, so check guests one by one)
      - Text and phone call MFA prompts in the sign-in logs over the last -Days days, overall and
        from the phone-only users
      - With -PricePerMessage, an estimated monthly bill for keeping texts for the phone-only users

    Provider pricing is not published by Microsoft and varies by provider and region, so pass the
    price from your own quote. Texts sent for password reset are not in the sign-in logs, so they
    are not counted. Dates come from Microsoft's documentation at the time of writing: check them.

    Nothing is changed. -CsvPath writes one row per user to a file.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft Entra ID P1 or P2 for the registration report and sign-in logs
    (Business Premium includes P1). Sign-in logs are kept for 30 days on P1 and P2.
    Graph permissions (delegated): AuditLog.Read.All, UserAuthenticationMethod.Read.All,
    RoleManagement.Read.Directory, Policy.Read.All.

.PARAMETER Days
    How many days of sign-in logs to read, 1 to 30. Default 30.

.PARAMETER PricePerMessage
    Optional. The price per text or call from your provider's quote, in your currency.

.PARAMETER CsvPath
    Optional. Write one row per user to this CSV file.

.EXAMPLE
    .\Get-SmsRetirementCost.ps1
    .\Get-SmsRetirementCost.ps1 -Days 30 -PricePerMessage 0.05
    .\Get-SmsRetirementCost.ps1 -CsvPath .\SmsRetirement.csv
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateRange(1, 30)]
    [int]$Days = 30,

    [ValidateRange(0, 10)]
    [double]$PricePerMessage = 0,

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

Connect-MgGraph -Scopes 'AuditLog.Read.All', 'UserAuthenticationMethod.Read.All',
    'RoleManagement.Read.Directory', 'Policy.Read.All' -NoWelcome

function Get-AllPages {
    param([string]$Uri)
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HashTable
        if ($page.ContainsKey('value')) { foreach ($i in $page['value']) { $items.Add($i) } }
        else { $items.Add($page) }
        $Uri = $page['@odata.nextLink']
    }
    return $items
}

function Invoke-OptionalRead {
    # For reads that some tenants can't do (beta settings, sign-in logs without P1).
    # Returns $null instead of failing, and leaves no handled error behind in $Error.
    param([string]$Uri)
    $before = $Error.Count
    try { return Get-AllPages -Uri $Uri }
    catch {
        while ($Error.Count -gt $before) { $Error.RemoveAt(0) }
        return $null
    }
}

# 1. Opt-out and registration campaign (Graph beta, so read defensively)
$policy = @(Invoke-OptionalRead -Uri 'beta/policies/authenticationMethodsPolicy')[0]
$optOut = 'not shown in Graph'
$campaign = 'not shown in Graph'
if ($policy) {
    if ($policy['optOutSettings'] -and $null -ne $policy['optOutSettings']['passkeyDynamicMigration']) {
        $optOut = if ($policy['optOutSettings']['passkeyDynamicMigration']) { 'On (pauses only until Feb 1)' } else { 'Off' }
    }
    $enforcement = $policy['registrationEnforcement']
    $state = if ($enforcement -and $enforcement['authenticationMethodsRegistrationCampaign']) {
        $enforcement['authenticationMethodsRegistrationCampaign']['state']
    }
    if ($state) {
        $campaign = switch ($state) { 'default' { 'Microsoft managed' } 'enabled' { 'Enabled' } 'disabled' { 'Disabled' } default { $state } }
    }
}

# 2. Active Global Administrators (they get the July 1, 2027 date)
$gaIds = @{}
$roles = Get-AllPages -Uri 'v1.0/directoryRoles?$select=id,displayName'
$ga = @($roles | Where-Object { $_['displayName'] -eq 'Global Administrator' })[0]
if ($ga) {
    foreach ($member in (Get-AllPages -Uri "v1.0/directoryRoles/$($ga['id'])/members?`$select=id")) { $gaIds[$member['id']] = $true }
}

# 3. Registered methods for every user
$phoneMethods = @('mobilePhone', 'alternateMobilePhone', 'officePhone')
$otherMfa = 'authenticator|softwareOneTimePasscode|hardwareOneTimePasscode|windowsHelloForBusiness|fido2|passKey|macOsSecureEnclaveKey'
$details = @(Get-AllPages -Uri 'v1.0/reports/authenticationMethods/userRegistrationDetails')

# 4. Text and call MFA prompts in the interactive sign-in logs
$since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
$signIns = Invoke-OptionalRead -Uri "beta/auditLogs/signIns?`$filter=createdDateTime ge $since&`$top=500"
$texts = @{}
if ($null -ne $signIns) {
    foreach ($s in @($signIns)) {
        if (-not $s) { continue }
        foreach ($step in @($s['authenticationDetails'])) {
            if ($step -and "$($step['authenticationMethod'])" -match 'text message|sms|phone call|voice') {
                $texts[$s['userId']] = 1 + [int]$texts[$s['userId']]
            }
        }
    }
}

$report = foreach ($u in $details) {
    $methods = @($u['methodsRegistered'] | Where-Object { $_ })
    $hasPhone = [bool]($methods | Where-Object { $phoneMethods -contains $_ })
    $hasOther = [bool]($methods | Where-Object { $_ -match $otherMfa })
    $isGa = $gaIds.ContainsKey($u['id'])
    $isGuest = $u['userType'] -eq 'guest'
    [pscustomobject]@{
        UserPrincipalName = $u['userPrincipalName']
        UserType          = $u['userType']
        GlobalAdmin       = $isGa
        PhoneOnly         = $hasPhone -and -not $hasOther
        TextsAndCalls     = [int]$texts[$u['id']]
        Date              = if ($isGa) { '2027-07-01' } elseif ($isGuest) { 'Check: 2027-07-01 external, 2027-02-01 internal' } else { '2027-02-01' }
    }
}
$report = @($report)

$phoneOnly = @($report | Where-Object PhoneOnly)
$later = @($phoneOnly | Where-Object { $_.GlobalAdmin -or $_.UserType -eq 'guest' })
$allTexts = ($texts.Values | Measure-Object -Sum).Sum
$allUsers = $texts.Count
$poTexts = ($phoneOnly | Measure-Object -Property TextsAndCalls -Sum).Sum
$poUsers = @($phoneOnly | Where-Object { $_.TextsAndCalls -gt 0 }).Count
$perMonth = [math]::Round([double]$poTexts * 30 / $Days)

$f = '{0,-36}{1}'
Write-Host ($f -f 'Passkey migration opt-out:', $optOut)
Write-Host ($f -f 'Registration campaign:', $campaign)
Write-Host ($f -f 'Users with registration data:', $report.Count)
Write-Host ($f -f 'Phone is their only MFA method:', $phoneOnly.Count)
Write-Host ($f -f '  of those, Global Admins/guests:', "$($later.Count) (July 1, 2027 for most)")
if ($null -eq $signIns) {
    Write-Host ($f -f "Texts and calls for MFA, $Days days:", 'no sign-in logs (needs Entra ID P1)')
}
else {
    Write-Host ($f -f "Texts and calls for MFA, $Days days:", "$([int]$allTexts) ($allUsers users)")
    Write-Host ($f -f '  from phone-only users:', "$([int]$poTexts) ($poUsers users)")
    Write-Host ($f -f 'Paid SMS estimate per month:', "$perMonth messages")
    if ($PricePerMessage -gt 0) {
        Write-Host ($f -f "  at $PricePerMessage per message:", ('{0:N2} a month' -f ($perMonth * $PricePerMessage)))
    }
    else {
        Write-Host '  Add -PricePerMessage with your provider''s quote to estimate the bill.'
    }
}
Write-Host 'Report only: nothing was changed.'

if ($CsvPath -and $PSCmdlet.ShouldProcess($CsvPath, 'Write per-user CSV')) {
    $report | Sort-Object -Property @{ Expression = 'PhoneOnly'; Descending = $true }, UserPrincipalName |
        Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "CSV written: $CsvPath"
}

Disconnect-MgGraph | Out-Null

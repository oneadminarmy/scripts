<#
.SYNOPSIS
    Read-only report: who loses self-service password reset (SSPR) when Microsoft-provided SMS and voice
    stop counting for reset and security questions retire.

.DESCRIPTION
    Reads every user's registered authentication methods from Microsoft Graph, removes the methods that
    are retiring for password reset (SMS, voice and security questions), and counts what is left against
    the number of methods your reset policy requires. Each user lands in one bucket:

      Ready              Enough reset methods survive the retirement.
      SmsOrVoice         Relies on SMS or voice calls to reset.
      SecurityQuestions  Relies on security questions (with or without a phone) to reset.
      NoResetMethod      Has no reset method at all, for example a passkey only.
      TooFewMethods      Has a surviving method, but fewer than the policy requires.

    Passkeys, FIDO2 security keys and Windows Hello are sign-in methods: Microsoft says passkeys alone do
    not satisfy SSPR, so they are not counted. Methods counted as surviving, conservatively:
      - Authenticator app (notification or code), counted once, because both come from the same phone.
      - Email one-time passcode.
      - Hardware OATH token (in preview for SSPR at recording time).
    Check that your Password reset and Authentication methods settings allow them.

    Admins follow a separate admin reset policy: two methods, and security questions never count. The
    script checks every user Graph marks as an admin against that rule, whatever -MethodsRequired says.

    Timeline (Microsoft message center MC1536049 and Microsoft Learn, at recording time):
      - Most users: SMS and voice retirement starts February 1, 2027; SMS and voice stop counting for
        reset 50 days after the rollout reaches the tenant.
      - Global Administrators and external users: the same, from July 1, 2027.
      - Security questions retire for SSPR in March 2027.

    Changes nothing in the tenant. It writes one CSV file, which -WhatIf previews instead of writing.
    Registration data can be a day or more behind. Disabled users are not listed.

    Needs Microsoft Entra ID P1 (Business Premium, E3) for the registration report, and a role such as
    Reports Reader or Global Reader.
    Graph scopes: AuditLog.Read.All, UserAuthenticationMethod.Read.All, RoleManagement.Read.Directory.

    From the One Admin Army video "Fix SSPR Before SMS and Security Questions Retire".
    Demo tenant: harborlane.example (fictional company used on the channel).

.PARAMETER MethodsRequired
    The "Number of methods required to reset" in Entra ID > Password reset > Authentication methods
    (1 or 2). Graph does not expose it, so you pass it here. Admins always need 2.

.PARAMETER IncludeGuests
    Also check guest accounts (most guests reset their password in their home tenant).

.PARAMETER CsvPath
    Where to save the full report. Default: SsprRecoveryGaps-<date>.csv in the current folder.

.EXAMPLE
    .\Get-SsprRecoveryGaps.ps1 -MethodsRequired 1

.EXAMPLE
    .\Get-SsprRecoveryGaps.ps1 -MethodsRequired 2 -CsvPath .\sspr-gaps.csv
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateSet(1, 2)]
    [int]$MethodsRequired,

    [switch]$IncludeGuests,

    [string]$CsvPath = (Join-Path (Get-Location) ('SsprRecoveryGaps-{0:yyyy-MM-dd}.csv' -f (Get-Date)))
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Verbose 'Installing Microsoft.Graph.Authentication for the current user'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

Connect-MgGraph -Scopes 'AuditLog.Read.All', 'UserAuthenticationMethod.Read.All', 'RoleManagement.Read.Directory' -NoWelcome

function Get-GraphAll {
    param([Parameter(Mandatory)][string]$Uri)
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HashTable
        foreach ($i in @($page['value'])) { if ($i) { $items.Add($i) } }
        $Uri = $page['@odata.nextLink']
    }
    $items
}

# Method names as returned in methodsRegistered
$phoneMethods     = @('mobilePhone', 'alternateMobilePhone', 'officePhone')   # Microsoft-provided SMS and voice
$questionMethod   = 'securityQuestion'
$appPush          = 'microsoftAuthenticatorPush'
$appCode          = 'softwareOneTimePasscode'
$otherSurviving   = @('email', 'hardwareOneTimePasscode')
$signInOnly       = 'passKey|fido2|windowsHelloForBusiness|macOsSecureEnclaveKey|microsoftAuthenticatorPasswordless|temporaryAccessPass'

# Active Global Administrators get the later SMS and voice date
$gaIds = @{}
$ga = Get-GraphAll -Uri 'v1.0/directoryRoles?$select=id,displayName' | Where-Object { $_['displayName'] -eq 'Global Administrator' }
if ($ga) {
    foreach ($m in (Get-GraphAll -Uri "v1.0/directoryRoles/$($ga['id'])/members?`$select=id")) { $gaIds[$m['id']] = $true }
}

Write-Output 'Reading registration details (this can take a minute in larger tenants)...'
$details = @(Get-GraphAll -Uri 'v1.0/reports/authenticationMethods/userRegistrationDetails')
if (-not $IncludeGuests) { $details = @($details | Where-Object { $_['userType'] -ne 'guest' }) }

$report = foreach ($u in $details) {
    $methods   = @($u['methodsRegistered'] | Where-Object { $_ })
    $isAdmin   = [bool]$u['isAdmin']
    $isGa      = $gaIds.ContainsKey($u['id'])
    $required  = if ($isAdmin) { 2 } else { $MethodsRequired }
    $phone     = @($methods | Where-Object { $phoneMethods -contains $_ })
    $questions = (-not $isAdmin) -and ($methods -contains $questionMethod)
    # Surviving reset methods: the authenticator app counts once (notification and code come from the
    # same phone), plus email and hardware OATH tokens
    $surviving = @($methods | Where-Object { $otherSurviving -contains $_ })
    if (($methods -contains $appCode) -or ($methods -contains $appPush)) { $surviving += 'authenticatorApp' }
    $passkey   = [bool]($methods | Where-Object { $_ -match $signInOnly })

    $bucket = if ($surviving.Count -ge $required) { 'Ready' }
              elseif ($questions) { 'SecurityQuestions' }
              elseif ($phone.Count -gt 0) { 'SmsOrVoice' }
              elseif ($surviving.Count -gt 0) { 'TooFewMethods' }
              else { 'NoResetMethod' }

    $deadline = switch ($bucket) {
        'Ready'             { '' }
        'SecurityQuestions' { 'March 2027 (security questions retire)' }
        'SmsOrVoice'        { if ($isGa -or $u['userType'] -eq 'guest') { '50 days after the July 1, 2027 rollout' } else { '50 days after the February 1, 2027 rollout' } }
        'NoResetMethod'     { 'Now (cannot reset today)' }
        'TooFewMethods'     { 'Now (cannot reset today)' }
    }

    [pscustomobject]@{
        UserPrincipalName = $u['userPrincipalName']
        DisplayName       = $u['userDisplayName']
        UserType          = $u['userType']
        Admin             = $isAdmin
        GlobalAdmin       = $isGa
        Bucket            = $bucket
        SurvivingMethods  = $surviving.Count
        MethodsRequired   = $required
        HasPasskey        = $passkey
        MethodsRegistered = ($methods -join ';')
        Deadline          = $deadline
    }
}
$report = @($report)

$count = { param($b) @($report | Where-Object { $_.Bucket -eq $b }).Count }
$adminsShort = @($report | Where-Object { $_.Admin -and $_.Bucket -ne 'Ready' }).Count

Write-Output ''
Write-Output ('Users checked:               {0,3}' -f $report.Count)
Write-Output ('Ready after retirement:      {0,3}' -f (& $count 'Ready'))
Write-Output ('At risk, SMS or voice:       {0,3}' -f (& $count 'SmsOrVoice'))
Write-Output ('At risk, security questions: {0,3}' -f (& $count 'SecurityQuestions'))
Write-Output ('No reset method at all:      {0,3}' -f (& $count 'NoResetMethod'))
Write-Output ('Too few methods today:       {0,3}' -f (& $count 'TooFewMethods'))
Write-Output ('Admins short of 2 methods:   {0,3}' -f $adminsShort)

$atRisk = @($report | Where-Object { $_.Bucket -ne 'Ready' } |
    Sort-Object @{ Expression = { $_.Admin }; Descending = $true }, Bucket, UserPrincipalName)
if ($atRisk.Count -gt 0) {
    Write-Output ''
    $atRisk | Select-Object -First 25 UserPrincipalName, Bucket, Admin, Deadline |
        Format-Table -AutoSize | Out-String -Width 160 | Write-Output
    if ($atRisk.Count -gt 25) { Write-Output "...and $($atRisk.Count - 25) more in the CSV." }
}
if ($adminsShort -gt 0) {
    Write-Warning "$adminsShort admin(s) will not have two reset methods that survive. Fix these first."
}

$report | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding utf8
if (-not $WhatIfPreference) { Write-Output "Full report: $CsvPath" }
Write-Output 'Report only: nothing was changed.'

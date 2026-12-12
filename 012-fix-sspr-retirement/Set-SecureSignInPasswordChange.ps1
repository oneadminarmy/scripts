<#
.SYNOPSIS
    Turns on "Allow password change after secure sign-in" in Microsoft Entra ID, so people who sign in
    with a passkey can change their password in My Sign-Ins without knowing the old one.

.DESCRIPTION
    Preview by default: shows the current setting and what would change, and changes nothing.
    Add -Apply to save, and -Apply -WhatIf to see the final step without saving.
    Add -TurnOff to roll back. Safe to run again: if the setting already matches, nothing is sent.

    Why: Microsoft says passkeys alone do not satisfy self-service password reset (SSPR). With this
    setting on, a user who signed in with a passkey, a FIDO2 security key or Windows Hello for Business
    changes their password in My Sign-Ins (Security info > Password > Change) without the current password.
    It is separate from SSPR: users do not need SSPR registration, and the reset policy's number of
    methods does not apply.

    The setting is tenant-wide (no group targeting), off by default, and Microsoft does not turn it on
    for you. At recording time it was not in the Entra admin center, only in the Microsoft Graph beta
    endpoint used here. Beta endpoints can change: check Microsoft's documentation before you rely on it.
    Hybrid accounts need password writeback so the new password reaches Active Directory.

    Needs Microsoft Entra ID P1 or P2 (Business Premium includes P1) and the Authentication Policy
    Administrator role (or higher).
    Graph scopes: Policy.Read.All to preview, Policy.ReadWrite.AuthenticationMethod for -Apply.

    From the One Admin Army video "Fix SSPR Before SMS and Security Questions Retire".
    Demo tenant: harborlane.example (fictional company used on the channel).
    Test in a lab tenant first. Run with -WhatIf before making changes.

.PARAMETER Apply
    Save the change. Without it the script only previews.

.PARAMETER TurnOff
    Turn the setting off instead of on (rollback).

.EXAMPLE
    .\Set-SecureSignInPasswordChange.ps1
    Preview only.

.EXAMPLE
    .\Set-SecureSignInPasswordChange.ps1 -Apply -WhatIf

.EXAMPLE
    .\Set-SecureSignInPasswordChange.ps1 -Apply

.EXAMPLE
    .\Set-SecureSignInPasswordChange.ps1 -TurnOff -Apply
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [switch]$Apply,

    [switch]$TurnOff
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Verbose 'Installing Microsoft.Graph.Authentication for the current user'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

$scopes = if ($Apply) { @('Policy.ReadWrite.AuthenticationMethod') } else { @('Policy.Read.All') }
Connect-MgGraph -Scopes $scopes -NoWelcome

$settingName = 'Allow password change after secure sign-in'
$configUri = 'beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/Password'

function Get-SettingState {
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    try {
        $cfg = Invoke-MgGraphRequest -Method GET -Uri $configUri -OutputType PSObject
    }
    catch {
        throw "Could not read the password method settings ($($_.Exception.Message)). The setting may not have reached this tenant yet, or the beta endpoint changed. Check Microsoft's documentation."
    }
    [bool]$cfg.allowPasswordChangeAfterSecureSignIn
}

$current = Get-SettingState
$want = -not $TurnOff
$label = { param($on) if ($on) { 'On' } else { 'Off' } }

Write-Output ("{0}: {1}" -f $settingName, (& $label $current))

if ($current -eq $want) {
    Write-Output ("Nothing to change. {0} is already {1}." -f $settingName, (& $label $want))
    return
}

$plan = "Turn it $(& $label $want) (applies to every user in the tenant)"
Write-Output "Planned change: $plan"

if (-not $Apply) {
    Write-Output 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply.'
    return
}

$body = @{
    '@odata.type'                        = '#microsoft.graph.passwordAuthenticationMethodConfiguration'
    allowPasswordChangeAfterSecureSignIn = $want
}

if ($PSCmdlet.ShouldProcess($settingName, $plan)) {
    Invoke-MgGraphRequest -Method PATCH -Uri $configUri -Body ($body | ConvertTo-Json) -ContentType 'application/json' | Out-Null
    $after = Get-SettingState
    Write-Output ("Saved. {0}: {1}" -f $settingName, (& $label $after))
    if ($after -ne $want) {
        Write-Warning 'The change did not show up yet. Graph can lag: run this again in a minute to confirm.'
    }
    elseif ($want) {
        Write-Output 'Tell users: sign in with your passkey, then My Sign-Ins > Security info > Password > Change.'
    }
}

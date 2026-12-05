<#
.SYNOPSIS
    Turns on Windows LAPS support in Microsoft Entra ID: the device setting
    "Enable Local Administrator Password Solution (LAPS)".

.DESCRIPTION
    Preview by default: shows the current device settings and the one change it would make, and changes nothing.
    Add -Apply to save, and -Apply -WhatIf to see the final step without saving.

    Microsoft Entra joined devices can only back up their LAPS password to Entra ID when this setting is on.
    Hybrid joined devices that back up to Entra ID do not need it, but turning it on does no harm.

    Why a script for one switch: the device registration policy API replaces the whole policy on every save.
    This script reads the current policy and sends every other setting back exactly as it found it
    (device quota per user, MFA to register or join, who can join and register, local administrators),
    changing only "localAdminPassword.isEnabled". It then reads the policy again and warns if anything
    else moved. Safe to run again: if LAPS is already on, it changes nothing.

    Needs the Cloud Device Administrator role (or higher) and the Graph scope
    Policy.ReadWrite.DeviceConfiguration. Works with Microsoft Entra ID Free.

    From the One Admin Army video "Windows LAPS in Intune: Kill the Shared Admin Password".
    Test in a lab tenant first. Run with -WhatIf before making changes.

.PARAMETER Apply
    Save the change. Without it the script only previews.

.EXAMPLE
    .\Enable-EntraLaps.ps1
    Preview only.

.EXAMPLE
    .\Enable-EntraLaps.ps1 -Apply -WhatIf
    Shows the final step without saving.

.EXAMPLE
    .\Enable-EntraLaps.ps1 -Apply
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Verbose 'Installing Microsoft.Graph.Authentication for the current user'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

$scopes = if ($Apply) { @('Policy.ReadWrite.DeviceConfiguration') } else { @('Policy.Read.DeviceConfiguration') }
Connect-MgGraph -Scopes $scopes -NoWelcome

$policyUri = 'v1.0/policies/deviceRegistrationPolicy'

function Get-DevicePolicy {
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    Invoke-MgGraphRequest -Method GET -Uri $policyUri -OutputType HashTable
}

function Get-Setting {
    # Safe lookup of a nested value, for example Get-Setting $policy 'azureADJoin', 'localAdmins'
    param($Object, [string[]]$Path)
    foreach ($key in $Path) {
        if ($null -eq $Object) { return $null }
        $Object = $Object[$key]
    }
    $Object
}

function Format-Membership {
    param($Membership)
    if ($null -eq $Membership) { return 'Not set' }
    $type = "$($Membership['@odata.type'])"
    $users = @($Membership['users'] | Where-Object { $_ }).Count
    $groups = @($Membership['groups'] | Where-Object { $_ }).Count
    switch -Wildcard ($type) {
        '*allDeviceRegistrationMembership' { 'All' }
        '*noDeviceRegistrationMembership' { 'None' }
        '*enumeratedDeviceRegistrationMembership' { "Selected ($users users, $groups groups)" }
        default { $type }
    }
}

function Get-PolicySummary {
    # Everything except LAPS, so we can prove the save changed nothing else
    param($Policy)
    [ordered]@{
        'Device quota per user'           = Get-Setting $Policy 'userDeviceQuota'
        'MFA to register or join'         = "$(Get-Setting $Policy 'multiFactorAuthConfiguration')"
        'Who can join'                    = Format-Membership (Get-Setting $Policy 'azureADJoin', 'allowedToJoin')
        'Who can register'                = Format-Membership (Get-Setting $Policy 'azureADRegistration', 'allowedToRegister')
        'Global admins are local admins'  = [bool](Get-Setting $Policy 'azureADJoin', 'localAdmins', 'enableGlobalAdmins')
        'Registering user is local admin' = Format-Membership (Get-Setting $Policy 'azureADJoin', 'localAdmins', 'registeringUsers')
    }
}

$policy = Get-DevicePolicy
$lapsOn = [bool](Get-Setting $policy 'localAdminPassword', 'isEnabled')
$before = Get-PolicySummary $policy

Write-Output '=== Microsoft Entra device settings ==='
Write-Output ("LAPS in Entra ID:   {0}" -f $(if ($lapsOn) { 'Enabled' } else { 'Disabled' }))
foreach ($item in $before.GetEnumerator()) {
    Write-Output ("{0,-33} {1}" -f "$($item.Key):", $item.Value)
}
Write-Output ''

if ($lapsOn) {
    Write-Output 'Nothing to change. LAPS is already enabled in Microsoft Entra ID.'
    return
}

Write-Output 'Plan: turn LAPS on, keep every other setting exactly as it is.'
if (-not $Apply) {
    Write-Output 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply, to make this change.'
    return
}

# The API replaces the whole policy, so send every updatable setting back as read.
# userDeviceQuota in particular resets to 0 if it is left out.
$body = [ordered]@{
    userDeviceQuota              = $policy['userDeviceQuota']
    multiFactorAuthConfiguration = $policy['multiFactorAuthConfiguration']
    azureADRegistration          = $policy['azureADRegistration']
    azureADJoin                  = $policy['azureADJoin']
    localAdminPassword           = @{ isEnabled = $true }
}

if ($PSCmdlet.ShouldProcess('Microsoft Entra device settings', 'Enable Local Administrator Password Solution (LAPS)')) {
    Invoke-MgGraphRequest -Method PUT -Uri $policyUri -Body ($body | ConvertTo-Json -Depth 10) -ContentType 'application/json' | Out-Null

    $after = Get-DevicePolicy
    $afterOn = [bool](Get-Setting $after 'localAdminPassword', 'isEnabled')
    $afterSummary = Get-PolicySummary $after
    $moved = @($before.Keys | Where-Object { "$($before[$_])" -ne "$($afterSummary[$_])" })

    Write-Output ("Saved. LAPS in Entra ID: {0}" -f $(if ($afterOn) { 'Enabled' } else { 'Disabled (check again in a minute)' }))
    if ($moved.Count -gt 0) {
        Write-Warning ("These settings changed during the save, check them in Entra ID > Devices > Device settings: {0}" -f ($moved -join ', '))
    }
    else {
        Write-Output 'Every other device setting is unchanged.'
    }
    Write-Output 'Next: deploy the Intune LAPS policy (Endpoint security > Account protection) to your device groups.'
}

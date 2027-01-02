<#
.SYNOPSIS
    Limits Teams chats and calls with outside organizations to the domains you name.

.DESCRIPTION
    Three changes, each skipped when it is already right:
      1. Outside organizations: from "every domain" to "only the domains on your list"
      2. Personal Teams accounts: they can no longer start a chat with your staff. Your staff can still
         start one. Add -BlockPersonalAccounts to stop both directions.
      3. Trial-only tenants: blocked. This is the default, and the script checks that it stays that way.

    BEFORE YOU APPLY: get your partner list. In the Teams admin center open Analytics & reports > Usage
    reports > External domain activity. Chats with every domain that is not on your list stop working.
    The other company has to allow your domain too.

    This does not block meetings. People from other domains can still join your meetings as anonymous
    guests if your meeting settings allow that.

    Preview by default. Add -Apply to save, or -Apply -WhatIf to see each step.
    Safe to repeat: domains are only added, never removed. With -Apply it first saves the current settings
    to a text file in this folder.

    To go back to "every domain":
        Set-CsTenantFederationConfiguration -AllowedDomains (New-CsEdgeAllowAllKnownDomains)
        Set-CsTenantFederationConfiguration -AllowTeamsConsumerInbound $true

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft Teams and the MicrosoftTeams PowerShell module 6.4.0 or later.
    Role: Teams Administrator.
    From the One Admin Army video "Fake IT Support on Teams: Lock Down External Chat".

.PARAMETER PartnerDomains
    The outside domains your staff may chat with, such as northpier.example.

.PARAMETER BlockPersonalAccounts
    Also stop your staff from starting chats with personal Teams accounts.

.PARAMETER Apply
    Save the changes. Without it the script only shows the plan.

.EXAMPLE
    .\Set-TeamsExternalLockdown.ps1 -PartnerDomains northpier.example, bluecrate.example
    .\Set-TeamsExternalLockdown.ps1 -PartnerDomains northpier.example, bluecrate.example -Apply -WhatIf
    .\Set-TeamsExternalLockdown.ps1 -PartnerDomains northpier.example, bluecrate.example -Apply
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$')]
    [string[]]$PartnerDomains,

    [switch]$BlockPersonalAccounts,

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

$minimum = [version]'6.4.0'
if (-not (Get-Module -ListAvailable -Name MicrosoftTeams | Where-Object { $_.Version -ge $minimum })) {
    Write-Host 'Installing MicrosoftTeams...'
    Install-Module MicrosoftTeams -MinimumVersion $minimum -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
}
Import-Module MicrosoftTeams -MinimumVersion $minimum
Connect-MicrosoftTeams | Out-Null

$org = Get-CsTenantFederationConfiguration -ErrorAction Stop
$wanted = @($PartnerDomains | ForEach-Object { $_.Trim().ToLowerInvariant() } | Sort-Object -Unique)
$current = @($org.AllowedDomains.AllowedDomain | ForEach-Object { "$($_.Domain)".ToLowerInvariant() } | Where-Object { $_ })
$missing = @($wanted | Where-Object { $current -notcontains $_ })

# 1. Build the plan. The list comes before the master switch, so nothing opens wider than you asked for.
$plan = [System.Collections.Generic.List[object]]::new()
if ($missing.Count) {
    $step = if ($current.Count) { "Add $($missing.Count) domain(s) to the allowed list" } else { "Allow only $($wanted.Count) domain(s), block the rest" }
    $plan.Add(@{ Target = 'Outside organizations'; Step = $step; Do = {
                $list = [System.Collections.Generic.List[string]]::new()
                foreach ($d in $missing) { $list.Add($d) }
                if ($current.Count) { Set-CsTenantFederationConfiguration -AllowedDomainsAsAList @{ Add = $list } -ErrorAction Stop }
                else { Set-CsTenantFederationConfiguration -AllowedDomainsAsAList $list -ErrorAction Stop }
            } })
}
if (-not $org.AllowFederatedUsers) {
    $plan.Add(@{ Target = 'Outside organizations'; Step = 'Turn on external access, so the list takes effect'
            Do = { Set-CsTenantFederationConfiguration -AllowFederatedUsers $true -ErrorAction Stop } })
}
if ($BlockPersonalAccounts) {
    if ($org.AllowTeamsConsumer) {
        $plan.Add(@{ Target = 'Personal Teams accounts'; Step = 'Block in both directions'
                Do = { Set-CsTenantFederationConfiguration -AllowTeamsConsumer $false -ErrorAction Stop } })
    }
}
elseif ($org.AllowTeamsConsumer -and $org.AllowTeamsConsumerInbound) {
    $plan.Add(@{ Target = 'Personal Teams accounts'; Step = 'Stop them from starting chats'
            Do = { Set-CsTenantFederationConfiguration -AllowTeamsConsumerInbound $false -ErrorAction Stop } })
}
if ("$($org.ExternalAccessWithTrialTenants)" -eq 'Allowed') {
    $plan.Add(@{ Target = 'Trial-only tenants'; Step = 'Block'
            Do = { Set-CsTenantFederationConfiguration -ExternalAccessWithTrialTenants 'Blocked' -ErrorAction Stop } })
}

# 2. Show it
Write-Host "Allowed after this run: $((@($current) + @($missing) | Sort-Object) -join ', ')"
if ($plan.Count -eq 0) {
    Write-Host 'Nothing to change.'
    Disconnect-MicrosoftTeams | Out-Null
    return
}
if (-not $Apply) {
    foreach ($s in $plan) { Write-Host "Planned: $($s.Step) ($($s.Target))" }
    Write-Host 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply.'
    Disconnect-MicrosoftTeams | Out-Null
    return
}

# 3. Save the settings as they are now, then change them
if (-not $WhatIfPreference) {
    $backup = Join-Path (Get-Location) "teams-external-before-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
    $org | Format-List * | Out-File -FilePath $backup -Width 4000 -Encoding utf8
    Write-Host "Saved current settings: $backup"
}
foreach ($s in $plan) {
    if ($PSCmdlet.ShouldProcess($s.Target, $s.Step)) {
        & $s.Do
        Write-Host "Done: $($s.Step) ($($s.Target))"
    }
}
if (-not $WhatIfPreference) {
    Write-Host 'Next: give it a few hours, then message a partner and ask an outside account to message you.'
}
Disconnect-MicrosoftTeams | Out-Null

<#
.SYNOPSIS
    Shows who outside your company can start a Teams chat or call with your staff.

.DESCRIPTION
    Read-only. Each line starts with one word:
      OPEN   Strangers can use this way in
      OK     Closed, or limited to the domains you chose
      CHECK  The script could not tell. Look under Users > External access in the Teams admin center.
      INFO   Worth knowing, not a problem by itself

    It reads the organization-wide settings and the Global (default) external access policy. People you
    gave a custom external access policy can differ from what it shows.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Microsoft Teams and the MicrosoftTeams PowerShell module. Role: Teams Administrator.
    From the One Admin Army video "Fake IT Support on Teams: Lock Down External Chat".

.EXAMPLE
    .\Get-TeamsExternalExposure.ps1
#>
[CmdletBinding(SupportsShouldProcess)]
param()

$ErrorActionPreference = 'Stop'

$minimum = [version]'6.4.0'
if (-not (Get-Module -ListAvailable -Name MicrosoftTeams | Where-Object { $_.Version -ge $minimum })) {
    Write-Host 'Installing MicrosoftTeams...'
    Install-Module MicrosoftTeams -MinimumVersion $minimum -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
}
Import-Module MicrosoftTeams -MinimumVersion $minimum
Connect-MicrosoftTeams | Out-Null

function Write-Line {
    param([string]$Status, [string]$Item, [string]$Detail)
    Write-Output ('{0,-6}{1,-27}{2}' -f $Status, $Item, $Detail)
}

$org = Get-CsTenantFederationConfiguration -ErrorAction Stop
$global = Get-CsExternalAccessPolicy -Identity Global -ErrorAction Stop

# A chosen list shows up as AllowedDomain entries. Without one, every known domain is allowed.
$allowed = @($org.AllowedDomains.AllowedDomain | ForEach-Object { $_.Domain } | Where-Object { $_ })
$shape = "$($org.AllowedDomains) $($org.AllowedDomains | Out-String)"
if ($null -ne $org.AllowedDomains) { $shape += " $($org.AllowedDomains.GetType().Name)" }
$everyone = -not $allowed.Count -and $shape -match 'AllowAllKnownDomains'
$blocked = @($org.BlockedDomains | Where-Object { $_ }).Count

if (-not $org.AllowFederatedUsers -or -not $global.EnableFederationAccess) { Write-Line 'OK' 'Outside organizations' 'blocked for most staff' }
elseif ($everyone) { Write-Line 'OPEN' 'Outside organizations' 'any company can message your staff' }
elseif ($allowed.Count) { Write-Line 'OK' 'Outside organizations' "only $($allowed.Count) chosen domain(s)" }
else { Write-Line 'CHECK' 'Outside organizations' 'no allowed list found' }

$personal = $org.AllowTeamsConsumer -and $global.EnableTeamsConsumerAccess
if (-not $personal) { Write-Line 'OK' 'Personal Teams accounts' 'blocked' }
elseif ($org.AllowTeamsConsumerInbound -and $global.EnableTeamsConsumerInbound) { Write-Line 'OPEN' 'Personal Teams accounts' 'can message your staff first' }
else { Write-Line 'OK' 'Personal Teams accounts' 'only if your staff start the chat' }

if ("$($org.ExternalAccessWithTrialTenants)" -eq 'Allowed') { Write-Line 'OPEN' 'Trial-only tenants' 'allowed' }
else { Write-Line 'OK' 'Trial-only tenants' 'blocked' }

Write-Line 'INFO' 'Blocked domains' "$blocked on the list"
if ($allowed.Count) { Write-Output "Allowed: $(($allowed | Sort-Object) -join ', ')" }
Write-Output 'Nothing was changed.'
Disconnect-MicrosoftTeams | Out-Null

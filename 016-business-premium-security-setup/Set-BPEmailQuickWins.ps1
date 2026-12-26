<#
.SYNOPSIS
    Fixes three Business Premium email settings: external auto-forwarding, the audit log and DKIM.

.DESCRIPTION
    Forwarding  Sets AutoForwardingMode to Off in the default outbound spam policy. The factory value,
                Automatic, can behave differently in older tenants, so Microsoft recommends choosing
                On or Off yourself.
    AuditLog    Turns on unified audit log ingestion.
    Dkim        Turns on DKIM signing for your custom domains. Exchange refuses until your two CNAME
                records are published. The script then prints the records you need and carries on.

    Preview by default. Add -Apply to save, or -Apply -WhatIf to see each step without saving.
    Safe to repeat: a setting that is already right is skipped.

    A brand-new tenant refuses some Exchange changes until "organization customization" is on. That
    switch is normal, happens once, and cannot be turned back off. The script asks for it as its own
    step, only when your tenant needs it.

    Before you turn forwarding off: list who forwards today, because their mail stops leaving.
        Get-Mailbox -ResultSize Unlimited | Where-Object { $_.ForwardingSmtpAddress }
    To allow one business case, create a separate outbound policy for that mailbox only.

    Demo tenant: harborlane.example (fictional company used on the channel).
    Requires Exchange Online. Role: Exchange Administrator.
    From the One Admin Army video "Business Premium: Every Security Setting to Turn On".

.PARAMETER Only
    Work on some of the three settings. Default: all of them.

.PARAMETER Apply
    Save the changes. Without it the script only shows the plan.

.EXAMPLE
    .\Set-BPEmailQuickWins.ps1
    .\Set-BPEmailQuickWins.ps1 -Apply -WhatIf
    .\Set-BPEmailQuickWins.ps1 -Apply

.EXAMPLE
    .\Set-BPEmailQuickWins.ps1 -Only Forwarding -Apply
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Forwarding', 'AuditLog', 'Dkim')]
    [string[]]$Only = @('Forwarding', 'AuditLog', 'Dkim'),

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'
# Exchange commands ignore the line above, so the ones below also say -ErrorAction Stop.
# Without it, a refused change would still print Done.

if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
    Write-Host 'Installing ExchangeOnlineManagement...'
    Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
}
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -ShowBanner:$false

function Invoke-WithRetry {
    # Right after organization customization is switched on, Exchange can refuse changes for a few
    # minutes. Only that refusal is retried. Handled errors are removed from $Error.
    param([scriptblock]$Action, [int]$Tries = 10)
    for ($try = 1; $try -le $Tries; $try++) {
        $before = $Error.Count
        try { & $Action; return }
        catch {
            if ($try -eq $Tries -or "$($_.Exception.Message)" -notmatch 'OrganizationCustomization|dehydrated|being upgraded') { throw }
            while ($Error.Count -gt $before) { $Error.RemoveAt(0) }
            Write-Host "  Waiting for Exchange to finish organization setup ($try)..."
            Start-Sleep -Seconds 30
        }
    }
}

# 1. Read the current state and build the plan
$plan = [System.Collections.Generic.List[object]]::new()

if ($Only -contains 'Forwarding') {
    $policy = @(Get-HostedOutboundSpamFilterPolicy -ErrorAction Stop | Where-Object { $_.IsDefault })[0]
    $mode = "$($policy.AutoForwardingMode)"
    Write-Host ('{0,-26}{1}' -f 'External auto-forwarding:', $mode)
    if ($mode -ne 'Off') { $plan.Add(@{ Do = 'Forwarding'; Target = 'Default outbound policy'; Step = 'Set auto-forwarding to Off'; Id = $policy.Identity }) }
}
if ($Only -contains 'AuditLog') {
    $audit = [bool](Get-AdminAuditLogConfig -ErrorAction Stop).UnifiedAuditLogIngestionEnabled
    Write-Host ('{0,-26}{1}' -f 'Unified audit log:', $(if ($audit) { 'On' } else { 'Off' }))
    if (-not $audit) { $plan.Add(@{ Do = 'AuditLog'; Target = 'Unified audit log'; Step = 'Turn on (can take an hour to show)' }) }
}
if ($Only -contains 'Dkim') {
    $configs = @(Get-DkimSigningConfig -ErrorAction Stop)
    $domains = @(Get-AcceptedDomain -ErrorAction Stop | ForEach-Object { "$($_.DomainName)" } | Where-Object { $_ -notmatch '\.onmicrosoft\.' })
    if ($domains.Count -eq 0) { Write-Host ('{0,-26}{1}' -f 'DKIM:', 'no custom domain in this tenant') }
    foreach ($d in $domains) {
        $c = @($configs | Where-Object { "$($_.Domain)" -eq $d })[0]
        $on = [bool]($c -and $c.Enabled)
        Write-Host ('{0,-26}{1} for {2}' -f 'DKIM:', $(if ($on) { 'On' } else { 'Off' }), $d)
        if (-not $on) { $plan.Add(@{ Do = 'Dkim'; Target = $d; Step = 'Turn on DKIM signing'; Exists = [bool]$c }) }
    }
}

if ($plan.Count -eq 0) {
    Write-Host 'Nothing to change.'
    Disconnect-ExchangeOnline -Confirm:$false
    return
}
if (-not $Apply) {
    foreach ($s in $plan) { Write-Host "Planned: $($s.Step) ($($s.Target))" }
    Write-Host 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply.'
    Disconnect-ExchangeOnline -Confirm:$false
    return
}

# 2. A new tenant needs organization customization once, before the first policy change
if ([bool](Get-OrganizationConfig -ErrorAction Stop).IsDehydrated) {
    $ready = $PSCmdlet.ShouldProcess('Exchange organization', 'Enable organization customization (once, permanent)')
    if ($ready) {
        Enable-OrganizationCustomization -ErrorAction Stop | Out-Null
        Write-Host 'Organization customization is on.'
    }
    elseif (-not $WhatIfPreference) {
        Write-Host 'Stopped: this tenant needs organization customization first. Nothing was changed.'
        Disconnect-ExchangeOnline -Confirm:$false
        return
    }
}

# 3. Make the changes
$pending = 0
foreach ($s in $plan) {
    if (-not $PSCmdlet.ShouldProcess($s.Target, $s.Step)) { continue }
    $saved = $true
    switch ($s.Do) {
        'Forwarding' { Invoke-WithRetry { Set-HostedOutboundSpamFilterPolicy -Identity $s.Id -AutoForwardingMode Off -ErrorAction Stop } }
        'AuditLog' { Invoke-WithRetry { Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true -ErrorAction Stop } }
        'Dkim' {
            $before = $Error.Count
            try {
                if (-not $s.Exists) { New-DkimSigningConfig -DomainName $s.Target -Enabled $false -ErrorAction Stop | Out-Null }
                Set-DkimSigningConfig -Identity $s.Target -Enabled $true -ErrorAction Stop
            }
            catch {
                # Almost always missing DNS records: show them, and keep going with the other settings
                $saved = $false
                $pending++
                $reason = "$($_.Exception.Message)" -replace '\s+', ' '
                while ($Error.Count -gt $before) { $Error.RemoveAt(0) }
                $c = @(Get-DkimSigningConfig -ErrorAction SilentlyContinue | Where-Object { "$($_.Domain)" -eq $s.Target })[0]
                Write-Warning "DKIM is not on for $($s.Target) yet: $reason"
                if ($c) {
                    Write-Host "  Publish CNAME selector1._domainkey to $($c.Selector1CNAME)"
                    Write-Host "  Publish CNAME selector2._domainkey to $($c.Selector2CNAME)"
                    Write-Host '  Then run this script again.'
                }
            }
        }
    }
    if ($saved) { Write-Host "Done: $($s.Step) ($($s.Target))" }
}
if (-not $WhatIfPreference) {
    Write-Host $(if ($pending) { "$pending DKIM domain(s) still need DNS records." } else { 'All changes saved.' })
}
Disconnect-ExchangeOnline -Confirm:$false

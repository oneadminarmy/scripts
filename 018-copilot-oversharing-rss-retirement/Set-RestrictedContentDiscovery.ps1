<#
.SYNOPSIS
    Hides the SharePoint sites you marked Hide = Yes from org-wide search and Microsoft 365 Copilot, using
    Restricted Content Discovery. Preview first: nothing changes without -Apply.

.DESCRIPTION
    Reads the CSV from Get-CopilotDiscoveryStatus.ps1 (columns Url and Hide). For every row whose Hide
    column is Yes, it turns on Restricted Content Discovery (Set-SPOSite -RestrictContentOrgWideSearch
    $true). Sites that are already hidden are left alone, so it is safe to run again. Use -Revert to turn
    it back off for the same rows.

    Without -Apply it only reports what it would change. With -Apply -WhatIf it shows the exact changes.
    With -Apply it makes them.

    What it does NOT do: it does not change permissions or sharing, and it does not remove anything from
    the search index. People who can open a site can still open it and search inside it. Large sites can
    take a while (Microsoft says over a week for sites with more than 500,000 items) to drop out of
    org-wide search and Copilot. Microsoft describes Restricted Content Discovery as a temporary control:
    fix the sharing on those sites too.

    Licensing: Microsoft 365 Copilot licenses and SharePoint Advanced Management. Role: SharePoint Administrator.
    Module: Microsoft.Online.SharePoint.PowerShell.
    Demo tenant: harborlane.example (fictional company used on the channel).
    From the One Admin Army video "Restricted SharePoint Search Ends Jan 31: Fix Copilot Now".

.PARAMETER TenantName
    The first part of your SharePoint address: for https://harborlane.sharepoint.com it is harborlane.

.PARAMETER CsvPath
    The CSV from Get-CopilotDiscoveryStatus.ps1, with Yes in the Hide column for the sites to hide.

.PARAMETER Apply
    Make the changes. Without it, the script only reports.

.PARAMETER Revert
    Turn Restricted Content Discovery back off for the rows marked Hide = Yes.

.EXAMPLE
    .\Set-RestrictedContentDiscovery.ps1 -TenantName harborlane -CsvPath .\sites-review.csv
    Preview only.

.EXAMPLE
    .\Set-RestrictedContentDiscovery.ps1 -TenantName harborlane -CsvPath .\sites-review.csv -Apply -WhatIf
    Shows each change. Drop -WhatIf to make them.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,62}$')]
    [string]$TenantName,

    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$CsvPath,

    [switch]$Apply,
    [switch]$Revert
)

$ErrorActionPreference = 'Stop'
$moduleName = 'Microsoft.Online.SharePoint.PowerShell'

$rows = @(Import-Csv -LiteralPath $CsvPath)
if (-not $rows -or -not ($rows[0].PSObject.Properties.Name -contains 'Url') -or
    -not ($rows[0].PSObject.Properties.Name -contains 'Hide')) {
    throw "The CSV needs Url and Hide columns. Make it with Get-CopilotDiscoveryStatus.ps1."
}
$tenant = $TenantName.ToLowerInvariant()
$pattern = "^https://$([regex]::Escape($tenant))\.sharepoint\.com/(sites|teams)/[^/?#]+$"
$targets = @($rows | Where-Object { "$($_.Hide)".Trim() -match '^(y|yes|true|1)$' } | ForEach-Object {
    $u = "$($_.Url)".Trim().TrimEnd('/')
    if ($u -notmatch $pattern) { Write-Warning "Skipped, not a SharePoint site in this tenant: $u"; return }
    $u
} | Sort-Object -Unique)

if (-not $targets) {
    Write-Host 'No rows have Hide = Yes. Nothing to change.'
    return
}

if (-not (Get-Module -ListAvailable -Name $moduleName)) {
    Write-Host "Installing $moduleName..."
    Install-Module $moduleName -Scope CurrentUser -Force -AllowClobber -WhatIf:$false
}
try {
    Import-Module $moduleName -DisableNameChecking -ErrorAction Stop
}
catch {
    if ($PSVersionTable.PSEdition -eq 'Core') {
        Import-Module $moduleName -DisableNameChecking -UseWindowsPowerShell
    }
    else { throw }
}
Connect-SPOService -Url "https://$tenant-admin.sharepoint.com"

$want = -not $Revert
$verb = if ($want) { 'Hide from org-wide search and Copilot' } else { 'Show in org-wide search and Copilot again' }
$changed = 0; $same = 0; $failed = 0

foreach ($url in $targets) {
    try {
        $now = [bool](Get-SPOSite -Identity $url).RestrictContentOrgWideSearch
    }
    catch {
        Write-Warning "Could not read $url : $($_.Exception.Message)"
        $failed++
        continue
    }
    if ($now -eq $want) {
        Write-Host "No change   $url"
        $same++
        continue
    }
    if (-not $Apply) {
        Write-Host "Would change $url  ($verb)"
        continue
    }
    if ($PSCmdlet.ShouldProcess($url, $verb)) {
        try {
            Set-SPOSite -Identity $url -RestrictContentOrgWideSearch $want
            Write-Host "Changed     $url  ($verb)"
            $changed++
        }
        catch {
            Write-Warning "Failed $url : $($_.Exception.Message)"
            $failed++
        }
    }
}

Write-Host ''
if (-not $Apply) {
    Write-Host 'Preview only. Run again with -Apply -WhatIf to see each change, then -Apply to make it.'
}
elseif ($changed -eq 0 -and $failed -eq 0 -and -not $WhatIfPreference) {
    Write-Host "Nothing to change: all $same site(s) already set."
}
else {
    Write-Host "Changed: $changed  Already set: $same  Failed: $failed"
}
if ($failed -gt 0) { exit 1 }

<#
.SYNOPSIS
    Read-only check: which SharePoint sites will Copilot and org-wide search start showing once
    Restricted SharePoint Search retires on January 31, 2027?

.DESCRIPTION
    Connects to SharePoint Online admin and reports:
      - whether Restricted SharePoint Search (RSS) is on, and its allowed list of sites
      - every SharePoint site (OneDrive excluded), with whether it is on the allowed list, whether it is
        already hidden with Restricted Content Discovery (RCD), and its external sharing setting
    Each site gets a Status:
      Allowed  on the RSS allowed list: searchable today and after the retirement
      Hidden   Restricted Content Discovery is already on
      Review   hidden from org-wide search and Copilot today only because RSS is on; it becomes
               discoverable after January 31, 2027 unless you hide it with RCD
      Visible  RSS is off and RCD is off: already discoverable today
    It writes the list to a CSV with an empty Hide column. Put Yes in Hide for every site that should stay
    out of org-wide search and Copilot, then run Set-RestrictedContentDiscovery.ps1 with that CSV.
    It changes nothing in the tenant.

    Licensing: Restricted Content Discovery needs Microsoft 365 Copilot licenses and SharePoint Advanced
    Management in the tenant. Role: SharePoint Administrator.
    Module: Microsoft.Online.SharePoint.PowerShell (SharePoint Online Management Shell). Windows PowerShell 5.1
    works best; on PowerShell 7 the script falls back to Windows PowerShell compatibility if it has to.
    Demo tenant: harborlane.example (fictional company used on the channel).
    From the One Admin Army video "Restricted SharePoint Search Ends Jan 31: Fix Copilot Now".

.PARAMETER TenantName
    The first part of your SharePoint address: for https://harborlane.sharepoint.com it is harborlane.

.PARAMETER OutputCsv
    Where to write the site list. Default: .\sites-review.csv

.EXAMPLE
    .\Get-CopilotDiscoveryStatus.ps1 -TenantName harborlane
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,62}$')]
    [string]$TenantName,

    [string]$OutputCsv = '.\sites-review.csv'
)

$ErrorActionPreference = 'Stop'
$moduleName = 'Microsoft.Online.SharePoint.PowerShell'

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

$adminUrl = "https://$($TenantName.ToLowerInvariant())-admin.sharepoint.com"
Connect-SPOService -Url $adminUrl

function ConvertTo-SiteUrl {
    # The allowed-list cmdlet can return plain strings or objects, so accept both.
    param($Item)
    if ($null -eq $Item) { return $null }
    if ($Item -is [string]) { return $Item.Trim().TrimEnd('/').ToLowerInvariant() }
    foreach ($name in 'Url', 'SiteUrl', 'Path') {
        if ($Item.PSObject.Properties[$name] -and $Item.$name) {
            return "$($Item.$name)".Trim().TrimEnd('/').ToLowerInvariant()
        }
    }
    return "$Item".Trim().TrimEnd('/').ToLowerInvariant()
}

# 1. Restricted SharePoint Search: on or off, and its allowed list
$rssOn = $false
$rssText = 'Unknown'
try {
    $rssText = (Get-SPOTenantRestrictedSearchMode | Out-String).Trim()
    $rssOn = $rssText -match 'Enabled'
}
catch {
    Write-Warning "Could not read the Restricted SharePoint Search mode: $($_.Exception.Message)"
}

$allowed = [System.Collections.Generic.HashSet[string]]::new()
if ($rssOn) {
    foreach ($a in @(Get-SPOTenantRestrictedSearchAllowedList)) {
        $u = ConvertTo-SiteUrl $a
        if ($u -and $u -like 'https://*') { [void]$allowed.Add($u) }
    }
}

# 2. Every SharePoint site, OneDrive excluded
$sites = @(Get-SPOSite -Limit All -IncludePersonalSite:$false |
    Where-Object { $_.Url -notlike '*-my.sharepoint.com*' -and $_.Template -notlike 'REDIRECTSITE*' })

$rows = foreach ($s in $sites) {
    $url = $s.Url.TrimEnd('/')
    $hidden = $false
    try {
        # The bulk listing does not include this property, so read each site.
        $hidden = [bool](Get-SPOSite -Identity $url).RestrictContentOrgWideSearch
    }
    catch {
        Write-Warning "Could not read $url : $($_.Exception.Message)"
    }
    $inAllowed = $allowed.Contains($url.ToLowerInvariant())
    $status = if ($hidden) { 'Hidden' }
              elseif ($inAllowed) { 'Allowed' }
              elseif ($rssOn) { 'Review' }
              else { 'Visible' }
    [pscustomobject]@{
        Url           = $url
        Title         = $s.Title
        Status        = $status
        InAllowedList = $inAllowed
        RcdOn         = $hidden
        Sharing       = "$($s.SharingCapability)"
        Hide          = ''
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('Review', 'Visible', 'Allowed', 'Hidden').IndexOf($_.Status) } }, Url)

Write-Host ''
Write-Host "Restricted SharePoint Search: $(if ($rssOn) { 'ON' } else { 'OFF' })  ($rssText)"
Write-Host "Allowed list: $($allowed.Count) site(s)"
foreach ($st in 'Review', 'Visible', 'Allowed', 'Hidden') {
    $n = @($rows | Where-Object Status -eq $st).Count
    Write-Host ("{0,-8} {1,4} site(s)" -f $st, $n)
}
Write-Host ''
$rows | Format-Table Status, InAllowedList, RcdOn, Sharing, Url -AutoSize

$rows | Export-Csv -Path $OutputCsv -NoTypeInformation -Encoding UTF8 -WhatIf:$false
Write-Host "Saved $($rows.Count) site(s) to $OutputCsv. Put Yes in the Hide column for each site to keep out of Copilot."
if ($rssOn) {
    Write-Host 'Review = hidden today only because Restricted SharePoint Search is on. After January 31, 2027 it shows up in org-wide search and Copilot.'
}

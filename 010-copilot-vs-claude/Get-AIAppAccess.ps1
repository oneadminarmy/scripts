<#
.SYNOPSIS
    Read-only report: which apps hold Microsoft Graph permissions to your mail, files, chats and calendars,
    which of them look like AI tools, and who consented.

.DESCRIPTION
    Before you buy Copilot, Claude or anything else, find out which AI tools people already connected.
    The report covers:
      - Your user consent setting (can users approve apps by themselves?)
      - Delegated permissions (an app acting as a signed-in user): granted for the whole organization
        by an admin, or by individual users for themselves
      - Application permissions (an app acting on its own, with no user signed in)

    Each app is marked as AI-looking when its name contains one of -AIKeywords, and every Microsoft Graph
    permission that reaches mail, files, sites, chats, meetings, calendars or notes is listed as sensitive.

    Changes nothing in the tenant. It writes one CSV file, which -WhatIf previews instead of writing.
    To remove an app's access: Entra admin center > Enterprise apps > the app > Permissions (or delete the app).

    Needs a role that can read applications and consent grants, for example Global Reader.
    Graph scopes: Application.Read.All, DelegatedPermissionGrant.Read.All, Policy.Read.All.
    Works with Microsoft Entra ID Free.

    Name matching is a heuristic: review every app with sensitive permissions, not just the AI-looking ones.
    Apps whose publisher name starts with "Microsoft" are skipped unless you add -IncludeMicrosoftApps.

    From the One Admin Army video "Copilot vs Claude for IT Admins: Honest Verdict".

.PARAMETER AIOnly
    Show only apps whose names look like AI tools.

.PARAMETER IncludeMicrosoftApps
    Also include apps published by Microsoft.

.PARAMETER AIKeywords
    Words that mark an app name as AI-looking (whole words, case-insensitive).

.PARAMETER OutputPath
    Where to write the CSV. Default: AIAppAccess-<date>.csv in the current folder.

.EXAMPLE
    .\Get-AIAppAccess.ps1

.EXAMPLE
    .\Get-AIAppAccess.ps1 -AIOnly

.EXAMPLE
    .\Get-AIAppAccess.ps1 -IncludeMicrosoftApps -OutputPath .\ai-apps.csv
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$AIOnly,

    [switch]$IncludeMicrosoftApps,

    [string[]]$AIKeywords = @('AI', 'GPT', 'ChatGPT', 'OpenAI', 'Claude', 'Anthropic', 'Copilot', 'Gemini',
        'Perplexity', 'LLM', 'Assistant', 'Notetaker', 'Transcribe', 'Transcription', 'Agent', 'MCP'),

    [string]$OutputPath = (Join-Path (Get-Location) ('AIAppAccess-{0:yyyy-MM-dd}.csv' -f (Get-Date)))
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Verbose 'Installing Microsoft.Graph.Authentication for the current user'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

Connect-MgGraph -Scopes 'Application.Read.All', 'DelegatedPermissionGrant.Read.All', 'Policy.Read.All' -NoWelcome

function Invoke-GraphGet {
    param([Parameter(Mandatory)][string]$Uri)
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
}

function Get-GraphAll {
    param([Parameter(Mandatory)][string]$Uri)
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-GraphGet -Uri $Uri
        foreach ($item in @($page.value)) { if ($item) { $items.Add($item) } }
        $Uri = $page.'@odata.nextLink'
    }
    $items
}

# Microsoft Graph permissions that reach people's content
$sensitivePattern = '^(Mail|MailboxItem|MailboxFolder|Files|Sites|Chat|ChatMessage|ChannelMessage|OnlineMeetingTranscript|OnlineMeetingRecording|Calendars|Notes|Contacts|People)\.|\.ReadWrite\.All$|^Directory\.ReadWrite\.All$'
$aiPattern = '(?i)\b(' + (($AIKeywords | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\b'

# 1. User consent setting
$authz = Invoke-GraphGet -Uri 'v1.0/policies/authorizationPolicy'
if ($authz.PSObject.Properties['value']) { $authz = @($authz.value)[0] }
$grantPolicies = @($authz.defaultUserRolePermissions.permissionGrantPoliciesAssigned | Where-Object { $_ })
$consentText = if ($grantPolicies -match 'microsoft-user-default-legacy') {
    'Users can consent to any app (least safe)'
}
elseif ($grantPolicies -match 'microsoft-user-default-low') {
    'Users can consent to verified publishers, for low-risk permissions only'
}
elseif ($grantPolicies -match 'ManagePermissionGrantsForSelf') {
    "Users can consent under a custom policy: $(($grantPolicies -match 'ManagePermissionGrantsForSelf') -join ', ')"
}
else {
    'Users cannot consent; an admin approves every app'
}

# 2. Microsoft Graph's own service principal (the resource the permissions point at)
$graphFilter = [uri]::EscapeDataString("displayName eq 'Microsoft Graph'")
$graphCandidates = @((Invoke-GraphGet -Uri "v1.0/servicePrincipals?`$filter=$graphFilter&`$select=id,displayName,servicePrincipalNames,appRoles").value)
$graphSp = $graphCandidates | Where-Object { @($_.servicePrincipalNames) -contains 'https://graph.microsoft.com' } | Select-Object -First 1
if (-not $graphSp) { throw 'Could not find the Microsoft Graph service principal in this tenant.' }
$appRoleNames = @{}
foreach ($r in @($graphSp.appRoles)) { $appRoleNames["$($r.id)"] = $r.value }

# 3. Delegated grants and application permissions to Microsoft Graph
Write-Output 'Reading consent grants...'
$delegated = @(Get-GraphAll -Uri 'v1.0/oauth2PermissionGrants' | Where-Object { $_.resourceId -eq $graphSp.id })
$appPerms = @(Get-GraphAll -Uri "v1.0/servicePrincipals/$($graphSp.id)/appRoleAssignedTo" |
    Where-Object { $_.principalType -eq 'ServicePrincipal' })

# 4. Build one row per app and permission type
$apps = @{}
function Get-App {
    param([string]$Id)
    if (-not $apps.ContainsKey($Id)) {
        try {
            $apps[$Id] = Invoke-GraphGet -Uri "v1.0/servicePrincipals/$($Id)?`$select=id,displayName,publisherName,appRoleAssignmentRequired,accountEnabled"
        }
        catch {
            # A grant can outlive its app. Report it instead of stopping.
            $apps[$Id] = [pscustomobject]@{ id = $Id; displayName = "(app not found) $Id"; publisherName = ''; appRoleAssignmentRequired = $false; accountEnabled = $false }
        }
    }
    $apps[$Id]
}

$rows = [System.Collections.Generic.List[object]]::new()

foreach ($group in ($delegated | Group-Object clientId)) {
    $app = Get-App -Id $group.Name
    $scopes = @($group.Group | ForEach-Object { "$($_.scope)".Split(' ', [StringSplitOptions]::RemoveEmptyEntries) } | Sort-Object -Unique)
    $orgWide = @($group.Group | Where-Object { $_.consentType -eq 'AllPrincipals' }).Count -gt 0
    $users = @($group.Group | Where-Object { $_.consentType -eq 'Principal' } | ForEach-Object { $_.principalId } | Sort-Object -Unique).Count
    $consent = if ($orgWide -and $users) { "Whole organization + $users user(s)" } elseif ($orgWide) { 'Whole organization' } else { "$users user(s)" }
    $rows.Add([pscustomobject]@{
            App                  = $app.displayName
            Publisher            = $app.publisherName
            LooksLikeAI          = [bool]($app.displayName -match $aiPattern)
            Type                 = 'Delegated (as the user)'
            Consent              = $consent
            Sensitive            = (@($scopes | Where-Object { $_ -match $sensitivePattern }) -join ', ')
            AllPermissions       = ($scopes -join ', ')
            AssignmentRequired   = [bool]$app.appRoleAssignmentRequired
            Enabled              = [bool]$app.accountEnabled
        })
}

foreach ($group in ($appPerms | Group-Object principalId)) {
    $app = Get-App -Id $group.Name
    $perms = @($group.Group | ForEach-Object { $n = $appRoleNames["$($_.appRoleId)"]; if ($n) { $n } else { "$($_.appRoleId)" } } | Sort-Object -Unique)
    $rows.Add([pscustomobject]@{
            App                  = $app.displayName
            Publisher            = $app.publisherName
            LooksLikeAI          = [bool]($app.displayName -match $aiPattern)
            Type                 = 'Application (no user)'
            Consent              = 'Admin, app-only'
            Sensitive            = (@($perms | Where-Object { $_ -match $sensitivePattern }) -join ', ')
            AllPermissions       = ($perms -join ', ')
            AssignmentRequired   = [bool]$app.appRoleAssignmentRequired
            Enabled              = [bool]$app.accountEnabled
        })
}

$all = @($rows)
if (-not $IncludeMicrosoftApps) { $all = @($all | Where-Object { "$($_.Publisher)" -notlike 'Microsoft*' }) }
if ($AIOnly) { $all = @($all | Where-Object { $_.LooksLikeAI }) }
$all = @($all | Sort-Object @{ Expression = { $_.LooksLikeAI }; Descending = $true }, @{ Expression = { [bool]$_.Sensitive }; Descending = $true }, App)

$withSensitive = @($all | Where-Object { $_.Sensitive })
$aiCount = @($all | Where-Object { $_.LooksLikeAI } | Select-Object -ExpandProperty App -Unique).Count

Write-Output ''
Write-Output "User consent: $consentText"
Write-Output ("Apps with Microsoft Graph access:   {0}" -f @($all | Select-Object -ExpandProperty App -Unique).Count)
Write-Output ("AI-looking apps:                    {0}" -f $aiCount)
Write-Output ("Entries with access to content:     {0}" -f $withSensitive.Count)

if ($all.Count -gt 0) {
    Write-Output ''
    $all | Select-Object -First 20 App, Type, Consent, Sensitive |
        Format-Table -AutoSize -Wrap | Out-String -Width 160 | Write-Output
}

$all | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding utf8
if (-not $WhatIfPreference) { Write-Output "Full report: $OutputPath" }

Write-Output ''
Write-Output 'Review: Entra admin center > Enterprise apps > the app > Permissions. Revoke what nobody approved.'

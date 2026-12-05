<#
.SYNOPSIS
    Creates a least-privilege Microsoft Entra custom role that can read Windows LAPS passwords, and nothing else.

.DESCRIPTION
    Preview by default: shows whether the role exists, what it would create or fix, and changes nothing.
    Add -Apply to save, and -Apply -WhatIf to see the final step without saving.

    The role gets exactly two permissions:
      - microsoft.directory/deviceLocalCredentials/password/read   (read the LAPS password)
      - microsoft.directory/deviceLocalCredentials/standard/read   (read backup details, without the password)

    The built-in roles that can read LAPS passwords (Cloud Device Administrator, Intune Administrator) can do
    far more. Give your helpdesk this role instead, then pair it with an Intune custom role that has
    "Remote tasks: Rotate Local Admin Password", as shown in the video.

    Safe to run again: if the role exists and already has both permissions, it changes nothing. If it exists
    but is missing a permission or is disabled, it adds the permission or enables it, and keeps any other
    permissions someone added (it lists them so you can review them).

    The script does not assign the role. Assign it in Entra ID > Roles and administrators, to a helpdesk
    group or user, scoped to an administrative unit of laptops if you use them.

    Custom roles need Microsoft Entra ID P1 or P2 (Business Premium includes P1).
    Needs the Privileged Role Administrator role (or higher) and the Graph scope RoleManagement.ReadWrite.Directory.

    From the One Admin Army video "Windows LAPS in Intune: Kill the Shared Admin Password".
    Test in a lab tenant first. Run with -WhatIf before making changes.

.PARAMETER RoleName
    Display name of the custom role. Default: 'LAPS Password Reader'.

.PARAMETER Apply
    Create or fix the role. Without it the script only previews.

.EXAMPLE
    .\New-LapsReaderRole.ps1
    Preview only.

.EXAMPLE
    .\New-LapsReaderRole.ps1 -Apply -WhatIf

.EXAMPLE
    .\New-LapsReaderRole.ps1 -RoleName 'Helpdesk LAPS Reader' -Apply
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [ValidateNotNullOrEmpty()]
    [string]$RoleName = 'LAPS Password Reader',

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Verbose 'Installing Microsoft.Graph.Authentication for the current user'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

$scopes = if ($Apply) { @('RoleManagement.ReadWrite.Directory') } else { @('RoleManagement.Read.Directory') }
Connect-MgGraph -Scopes $scopes -NoWelcome

$wanted = @(
    'microsoft.directory/deviceLocalCredentials/password/read'
    'microsoft.directory/deviceLocalCredentials/standard/read'
)
$description = 'Read Windows LAPS passwords and backup details for devices. Nothing else. Created by New-LapsReaderRole.ps1.'

function Get-GraphAll {
    param([Parameter(Mandatory)][string]$Uri)
    $WhatIfPreference = $false   # reads always run, even in a -WhatIf preview
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
        foreach ($item in @($page.value)) { if ($item) { $items.Add($item) } }
        $Uri = $page.'@odata.nextLink'
    }
    $items
}

$definitions = @(Get-GraphAll -Uri 'v1.0/roleManagement/directory/roleDefinitions')
$sameName = @($definitions | Where-Object { $_.displayName -eq $RoleName })

if (@($sameName | Where-Object { $_.isBuiltIn }).Count -gt 0) {
    throw "'$RoleName' is the name of a built-in role. Choose another name with -RoleName."
}
if ($sameName.Count -gt 1) {
    throw "More than one custom role is called '$RoleName'. Rename or delete the extras in Entra ID > Roles and administrators."
}

$role = $sameName | Select-Object -First 1

if (-not $role) {
    Write-Output "Role '$RoleName' not found."
    Write-Output 'Plan: create it with 2 permissions:'
    $wanted | ForEach-Object { Write-Output "  - $_" }

    if (-not $Apply) {
        Write-Output ''
        Write-Output 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply, to create the role.'
        return
    }

    $body = @{
        displayName     = $RoleName
        description     = $description
        isEnabled       = $true
        rolePermissions = @(@{ allowedResourceActions = $wanted })
    }
    if ($PSCmdlet.ShouldProcess("Custom role '$RoleName'", 'Create with LAPS password read permissions')) {
        $created = Invoke-MgGraphRequest -Method POST -Uri 'v1.0/roleManagement/directory/roleDefinitions' `
            -Body ($body | ConvertTo-Json -Depth 6) -ContentType 'application/json' -OutputType PSObject
        Write-Output "Created: $($created.displayName)"
        $wanted | ForEach-Object { Write-Output "  $($_ -replace '^microsoft\.directory/', '')" }
        Write-Output 'Next: assign it in Entra ID > Roles and administrators, scoped to your laptops if you use administrative units.'
    }
    return
}

# The role exists: check its permissions and state
$current = @($role.rolePermissions | ForEach-Object { $_.allowedResourceActions } | Where-Object { $_ })
$missing = @($wanted | Where-Object { $current -notcontains $_ })
$extra = @($current | Where-Object { $wanted -notcontains $_ })

Write-Output "Role '$RoleName' found. Enabled: $($role.isEnabled). Permissions: $($current.Count)"
if ($extra.Count -gt 0) {
    Write-Warning ("The role has permissions beyond LAPS. Review them, this script leaves them in place: {0}" -f ($extra -join ', '))
}

$plan = [System.Collections.Generic.List[string]]::new()
foreach ($m in $missing) { $plan.Add("Add permission $m") }
if (-not $role.isEnabled) { $plan.Add('Enable the role') }

if ($plan.Count -eq 0) {
    Write-Output 'Nothing to change. The role already has both LAPS permissions.'
    return
}

Write-Output 'Plan:'
$plan | ForEach-Object { Write-Output "  - $_" }
if (-not $Apply) {
    Write-Output ''
    Write-Output 'Preview only. Nothing was changed. Add -Apply -WhatIf, then -Apply, to fix the role.'
    return
}

$body = @{
    isEnabled       = $true
    rolePermissions = @(@{ allowedResourceActions = @($current + $missing | Select-Object -Unique) })
}
if ($PSCmdlet.ShouldProcess("Custom role '$RoleName'", ($plan -join '; '))) {
    Invoke-MgGraphRequest -Method PATCH -Uri "v1.0/roleManagement/directory/roleDefinitions/$($role.id)" `
        -Body ($body | ConvertTo-Json -Depth 6) -ContentType 'application/json' | Out-Null
    Write-Output "Updated: $RoleName"
}

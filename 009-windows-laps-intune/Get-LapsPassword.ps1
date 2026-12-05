<#
.SYNOPSIS
    Shows a device's Windows LAPS backup details, and with -Reveal, retrieves its local admin password
    from Microsoft Entra ID.

.DESCRIPTION
    Without -Reveal (the default), the script reads no secret: it finds the device and shows when its password
    was last backed up and when it is next due to rotate. Nothing is logged as a password retrieval.

    With -Reveal, it retrieves the current managed account name and password. Every retrieval creates an
    audit event in Microsoft Entra ID ("Recover device local administrator password"), which is the point:
    people who read a password are on record. -Reveal -WhatIf shows which device it would read, and reads nothing.

    Changes nothing in the tenant. After someone uses the password, the LAPS policy's post-authentication
    action rotates it automatically. If a password may have leaked, rotate it now in Intune:
    Devices > All devices > the device > ... > Rotate local admin password.

    Needs:
      - Without -Reveal: DeviceLocalCredential.ReadBasic.All (for example Helpdesk Administrator or Security Reader)
      - With -Reveal: DeviceLocalCredential.Read.All, and a role with
        microsoft.directory/deviceLocalCredentials/password/read (Cloud Device Administrator, Intune
        Administrator, or the custom role from New-LapsReaderRole.ps1)

    From the One Admin Army video "Windows LAPS in Intune: Kill the Shared Admin Password".

.PARAMETER DeviceName
    The device's name in Microsoft Entra ID, for example 'HL-WH-LT07'.

.PARAMETER Reveal
    Retrieve and show the password. Creates an audit event.

.PARAMETER IncludeHistory
    With -Reveal, also show older passwords still stored for the device (newest first).

.EXAMPLE
    .\Get-LapsPassword.ps1 -DeviceName 'HL-WH-LT07'
    Backup details only, no password.

.EXAMPLE
    .\Get-LapsPassword.ps1 -DeviceName 'HL-WH-LT07' -Reveal -WhatIf
    Shows which device it would read, and reads nothing.

.EXAMPLE
    .\Get-LapsPassword.ps1 -DeviceName 'HL-WH-LT07' -Reveal
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$DeviceName,

    [switch]$Reveal,

    [switch]$IncludeHistory
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Verbose 'Installing Microsoft.Graph.Authentication for the current user'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -WhatIf:$false
}
Import-Module Microsoft.Graph.Authentication

$lapsScope = if ($Reveal) { 'DeviceLocalCredential.Read.All' } else { 'DeviceLocalCredential.ReadBasic.All' }
Connect-MgGraph -Scopes 'Device.Read.All', $lapsScope -NoWelcome

# Optional headers that label these reads in Microsoft's logs
$lapsHeaders = @{ 'ocp-client-name' = 'Get-LapsPassword.ps1'; 'ocp-client-version' = '1.0' }

function Invoke-GraphGet {
    param([Parameter(Mandatory)][string]$Uri, [hashtable]$Headers = @{})
    $WhatIfPreference = $false   # the metadata reads always run, even in a -WhatIf preview
    Invoke-MgGraphRequest -Method GET -Uri $Uri -Headers $Headers -OutputType PSObject
}

function ConvertFrom-LapsBase64 {
    # Graph returns the password Base64-encoded. Handle both UTF-8 and UTF-16 (little endian) payloads.
    param([Parameter(Mandatory)][string]$Value)
    $bytes = [Convert]::FromBase64String($Value)
    $utf16 = $bytes.Length -ge 2 -and ($bytes.Length % 2) -eq 0
    if ($utf16) {
        for ($i = 1; $i -lt $bytes.Length; $i += 2) {
            if ($bytes[$i] -ne 0) { $utf16 = $false; break }
        }
    }
    if ($utf16) { [Text.Encoding]::Unicode.GetString($bytes) } else { [Text.Encoding]::UTF8.GetString($bytes) }
}

function Get-LapsInfo {
    param([Parameter(Mandatory)][string]$Uri)
    $response = Invoke-GraphGet -Uri $Uri -Headers $lapsHeaders
    # The documented response wraps the object in "value"; accept both shapes
    if ($response.PSObject.Properties['value'] -and $response.value) { $response.value } else { $response }
}

# 1. Find the device
$filter = [uri]::EscapeDataString("displayName eq '$($DeviceName.Replace("'", "''"))'")
$found = @((Invoke-GraphGet -Uri "v1.0/devices?`$filter=$filter&`$select=id,deviceId,displayName,operatingSystem,trustType").value)
if ($found.Count -eq 0) { throw "Device not found in Microsoft Entra ID: $DeviceName" }
if ($found.Count -gt 1) {
    $list = ($found | ForEach-Object { "$($_.displayName) ($($_.trustType))" }) -join ', '
    throw "More than one device is called $DeviceName ($list). Remove the stale record in Entra ID, then run again."
}
$device = $found[0]

# 2. Backup details, no password
$infoUri = "v1.0/directory/deviceLocalCredentials/$($device.deviceId)"
try {
    $info = Get-LapsInfo -Uri $infoUri
}
catch {
    if ("$($_.Exception.Message) $($_.ErrorDetails.Message)" -match 'NotFound|404') {
        throw "No LAPS backup found for $DeviceName. Check that the device is in a LAPS policy device group and that LAPS is enabled in Entra ID device settings."
    }
    throw
}

Write-Output ("Device:        {0}" -f $device.displayName)
if ($info.lastBackupDateTime) { Write-Output ("Last backup:   {0:yyyy-MM-dd HH:mm} UTC" -f ([datetime]$info.lastBackupDateTime).ToUniversalTime()) }
if ($info.refreshDateTime) { Write-Output ("Next rotation: {0:yyyy-MM-dd HH:mm} UTC" -f ([datetime]$info.refreshDateTime).ToUniversalTime()) }

if (-not $Reveal) {
    Write-Output ''
    Write-Output 'Password not retrieved. Add -Reveal to read it (logged in the Entra ID audit log).'
    return
}

# 3. The password itself, only with -Reveal and only if ShouldProcess agrees
if (-not $PSCmdlet.ShouldProcess($device.displayName, 'Retrieve the local admin password (logged in the Entra ID audit log)')) {
    return
}

$secret = Get-LapsInfo -Uri "$($infoUri)?`$select=credentials"
$credentials = @($secret.credentials | Where-Object { $_ } | Sort-Object { [datetime]$_.backupDateTime } -Descending)
if ($credentials.Count -eq 0) {
    throw "No password returned for $DeviceName. Check that you have DeviceLocalCredential.Read.All and a role that can read LAPS passwords."
}

$shown = if ($IncludeHistory) { $credentials } else { @($credentials[0]) }
$first = $true
foreach ($c in $shown) {
    Write-Output ''
    Write-Output $(if ($first) { '=== Current password ===' } else { '=== Older password ===' })
    Write-Output ("Account:   {0}" -f $c.accountName)
    Write-Output ("Password:  {0}" -f (ConvertFrom-LapsBase64 -Value $c.passwordBase64))
    Write-Output ("Backed up: {0:yyyy-MM-dd HH:mm} UTC" -f ([datetime]$c.backupDateTime).ToUniversalTime())
    $first = $false
}

Write-Output ''
Write-Output 'The policy rotates this password after it is used. Suspect a leak? Rotate it now in Intune.'

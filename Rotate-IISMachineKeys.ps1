#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Generates a new ASP.NET machineKey (validationKey and decryptionKey) and writes it into
    every web.config under the IIS sites on this server. Runs as a dry run unless -Apply is given.

.PARAMETER Apply
    Write the changes. Without it, the script only reports what it would change.

.PARAMETER KeyFile
    Reuse a key file created on another farm server. Every server in a web farm must use the
    same keys, so the first server generates the keys and the rest reuse the file.

.PARAMETER IncludeMachineConfig
    Also update machineKey in machine.config (the .NET Framework 4.x machine.config files).
    Only do this if machine.config sets a machineKey explicitly.

.EXAMPLE
    .\Rotate-IISMachineKeys.ps1                        # dry run, new keys generated, nothing written
    .\Rotate-IISMachineKeys.ps1 -Apply                 # generate keys and write them
    .\Rotate-IISMachineKeys.ps1 -Apply -KeyFile C:\Temp\machinekeys-<stamp>.json   # farm member

.NOTES
    - The key file contains secrets. Store it securely and delete it when the rotation is done.
    - Every existing web.config is backed up as <file>.bak-<timestamp> before it is changed.
    - After -Apply, restart IIS (iisreset /restart). Existing sessions and ViewState will stop
      validating, so users may need to sign in again.
    - Run it on every server in the farm with the same key file, at the same time.
#>

[CmdletBinding()]
param(
    [switch]$Apply,
    [string]$KeyFile,
    [switch]$IncludeMachineConfig
)

$ErrorActionPreference = 'Stop'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

function New-HexKey {
    param([int]$Bytes)
    $buf = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buf) } finally { $rng.Dispose() }
    -join ($buf | ForEach-Object { $_.ToString('X2') })
}

# ------------------------------------------------ 1. Get the key set
if ($KeyFile) {
    $keys = Get-Content -LiteralPath $KeyFile -Raw | ConvertFrom-Json
    Write-Host "Using keys from $KeyFile"
}
else {
    $keys = [pscustomobject]@{
        validationKey = New-HexKey -Bytes 64    # 128 hex characters
        decryptionKey = New-HexKey -Bytes 32    # 64 hex characters (AES-256)
    }
    $outDir  = Join-Path $env:SystemDrive 'Temp'
    $outFile = Join-Path $outDir "machinekeys-$stamp.json"
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    $keys | ConvertTo-Json | Set-Content -LiteralPath $outFile -Encoding UTF8
    Write-Host "New keys saved to $outFile. Copy it to the other farm servers, then delete it."
}

if ($keys.validationKey.Length -ne 128 -or $keys.decryptionKey.Length -ne 64) {
    throw 'Key lengths are wrong: validationKey must be 128 hex characters and decryptionKey 64.'
}

# ------------------------------------------------ 2. Find config files
$roots = @("$env:SystemDrive\inetpub")
if (Get-Module -ListAvailable -Name WebAdministration) {
    Import-Module WebAdministration
    $roots += @(Get-Website | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) })
}
$roots = @($roots | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)

$files = @(Get-ChildItem -Path $roots -Recurse -Force -File -Filter 'web.config')

if ($IncludeMachineConfig) {
    $machineConfigs = @(
        "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config",
        "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Config\machine.config"
    )
    $files += @($machineConfigs | Where-Object { Test-Path $_ } | ForEach-Object { Get-Item -LiteralPath $_ })
}

# ------------------------------------------------ 3. Update each file
function Set-MachineKey {
    param([string]$Path)

    [xml]$xml = Get-Content -LiteralPath $Path -Raw
    $node = $xml.SelectSingleNode('/configuration/system.web/machineKey')
    if (-not $node) { return 'skipped (no machineKey element)' }

    $node.SetAttribute('validationKey', $keys.validationKey)
    $node.SetAttribute('decryptionKey', $keys.decryptionKey)
    if (-not $node.HasAttribute('validation')) { $node.SetAttribute('validation', 'HMACSHA256') }
    if (-not $node.HasAttribute('decryption')) { $node.SetAttribute('decryption', 'AES') }
    if ($node.HasAttribute('autoGenerate')) { $node.RemoveAttribute('autoGenerate') }

    if (-not $Apply) { return 'would update (dry run)' }

    Copy-Item -LiteralPath $Path -Destination "$Path.bak-$stamp" -Force
    $xml.Save($Path)
    return 'updated (backup saved)'
}

$report = foreach ($f in $files) {
    try   { $status = Set-MachineKey -Path $f.FullName }
    catch { $status = "error: $($_.Exception.Message)" }
    [pscustomobject]@{ File = $f.FullName; Status = $status }
}

# ------------------------------------------------ 4. Output
Write-Host ''
if (-not $Apply) { Write-Host 'DRY RUN: nothing was written. Add -Apply to make the changes.' }
Write-Host "Config files checked: $($files.Count)"
$report | Format-Table -AutoSize -Wrap

if ($Apply -and ($report | Where-Object { $_.Status -like 'updated*' })) {
    Write-Host 'Next: restart IIS with  iisreset /restart  and make sure every farm server uses the same key file.' -ForegroundColor Yellow
}

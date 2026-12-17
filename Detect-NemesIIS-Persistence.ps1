<#
.SYNOPSIS
    Read-only detection for post-exploitation persistence and artifacts described for
    NemesIIS (CVE-2026-142748) in the Palo Alto Unit 42 write-up. Changes nothing on the host.

.NOTES
    Run from an elevated PowerShell session.
      HIGH   = a specific indicator from the article was found. Treat as a possible compromise.
      REVIEW = unusual, and may be legitimate. Check it.
      INFO   = context only.
    A clean run does not prove the server is clean. It does not cover the cached Base64 loader
    or WinSxS ownership changes, which need manual checks. Patch status is checked separately
    by Check-CVE-2026-IIS.ps1. Scanning user and ProgramData folders can take several minutes.
#>

$ErrorActionPreference = 'SilentlyContinue'

$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding {
    param([string]$Severity, [string]$Area, [string]$Item, [string]$Detail)
    $findings.Add([pscustomobject]@{ Severity = $Severity; Area = $Area; Item = $Item; Detail = $Detail })
}

$sys   = $env:SystemDrive
$win   = $env:WINDIR
$procs = @(Get-CimInstance Win32_Process)

# Temporary ASP.NET folders (preStartInitList.web and miner/loader staging)
$tempAspRoots = @(
    (Join-Path $win 'Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files'),
    (Join-Path $win 'Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files')
) | Where-Object { Test-Path $_ }

# Locations to scan for dropped files
$scanRoots = @("$sys\ProgramData", "$sys\Users", "$sys\inetpub", "$win\Temp", "$win\SystemTemp") + $tempAspRoots |
    Where-Object { Test-Path $_ }

# ------------------------------------------------ 1. preStartInitList.web persistence
# The article: a DLL in a Temporary ASP.NET Files folder, listed in preStartInitList.web,
# loads every time an app pool starts. No service, task or Run key is involved.
foreach ($f in Get-ChildItem -Path $tempAspRoots -Recurse -Force -File -Filter 'preStartInitList.web') {
    $entries = @(Get-Content -Path $f.FullName | Where-Object { $_.Trim() -ne '' })
    if ($entries.Count -gt 0) {
        $dlls = @(Get-ChildItem -Path $f.DirectoryName -Filter '*.dll' -File | ForEach-Object { $_.Name })
        $dllListed = @($entries | Where-Object { $_ -match '\.dll' })
        $sev = if ($dllListed) { 'HIGH' } else { 'REVIEW' }
        Add-Finding $sev 'preStartInitList.web' $f.FullName ("Entries: " + ($entries -join '; ') + ". DLLs in folder: " + ($dlls -join ', '))
    }
}

# ------------------------------------------------ 2. Renamed miner (XMRig in IIS Express clothing)
foreach ($p in $procs | Where-Object { $_.Name -eq 'iisexpress_worker.exe' -or $_.Name -match 'xmrig|monero' }) {
    $conns = @(Get-NetTCPConnection -OwningProcess $p.ProcessId -State Established |
        ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" } | Select-Object -Unique)
    Add-Finding 'HIGH' 'Miner process' "$($p.Name) (PID $($p.ProcessId))" ("Path: $($p.ExecutablePath). Established connections: " + ($conns -join ', '))
}

# iisexpress_worker.exe anywhere on disk, outside the IIS Express install folder
foreach ($e in Get-ChildItem -Path $scanRoots -Recurse -Force -File -Filter 'iisexpress_worker.exe') {
    if ($e.FullName -notlike "$env:ProgramFiles\IIS Express\*") {
        Add-Finding 'HIGH' 'Renamed miner on disk' $e.FullName ("Size $($e.Length) bytes. Compare the SHA256 with a known XMRig build.")
    }
}

# ------------------------------------------------ 3. Sorry ransomware and staging artifacts
foreach ($s in Get-ChildItem -Path $scanRoots -Recurse -Force -File -Filter '*.sorry') {
    Add-Finding 'HIGH' 'Ransomware file' $s.FullName 'File with .sorry extension.'
}
foreach ($t in Get-ChildItem -Path $scanRoots -Recurse -Force -File -Include '*.tmpab', '*.tmpac') {
    Add-Finding 'REVIEW' 'Ransomware temp file' $t.FullName 'Temp file with .tmpab or .tmpac extension.'
}

# README.md ransom note (article gives SHA256 prefix c172cb49)
foreach ($r in Get-ChildItem -Path $scanRoots -Recurse -Force -File -Filter 'README.md' | Where-Object { $_.Length -lt 1MB }) {
    $h = (Get-FileHash -Path $r.FullName -Algorithm SHA256).Hash
    if ($h -like 'c172cb49*') {
        Add-Finding 'HIGH' 'Ransom note' $r.FullName "SHA256 $h matches the article's ransom note prefix."
    }
}

# C:\ProgramData\DeviceHealth_<10 hex>\project.xml
foreach ($d in Get-ChildItem -Path "$sys\ProgramData" -Directory -Force | Where-Object { $_.Name -cmatch '^DeviceHealth_[0-9A-Fa-f]{10}$' }) {
    $proj = Test-Path (Join-Path $d.FullName 'project.xml')
    Add-Finding 'HIGH' 'Loader folder' $d.FullName ("project.xml present: $proj. This is an MSBuild project.")
}

# C:\Windows\SystemTemp\nemesis_url\main_<PID>.txt
if (Test-Path "$win\SystemTemp\nemesis_url") {
    $mains = @(Get-ChildItem -Path "$win\SystemTemp\nemesis_url" -Force | ForEach-Object { $_.Name })
    Add-Finding 'HIGH' 'Loader staging' "$win\SystemTemp\nemesis_url" ("Contents: " + ($mains -join ', '))
}

# C:\Windows\Temp\H_<6 hex>\*.txt
foreach ($h in Get-ChildItem -Path "$win\Temp" -Directory -Force | Where-Object { $_.Name -cmatch '^H_[0-9A-Fa-f]{6}$' }) {
    Add-Finding 'HIGH' 'Loader staging' $h.FullName 'Folder matches the article pattern H_<6 hex>.'
}

# ------------------------------------------------ 4. Scheduled tasks
# The article: a self-deleting task named D<ID> under \Microsoft\Windows\DeviceHealth\
foreach ($t in @(Get-ScheduledTask -TaskPath '\Microsoft\Windows\DeviceHealth\')) {
    $sev = if ($t.TaskName -cmatch '^D\d+$') { 'HIGH' } else { 'REVIEW' }
    Add-Finding $sev 'Scheduled task' "$($t.TaskPath)$($t.TaskName)" "State: $($t.State). Review its action and author."
}

# Any task whose action points at the artifacts above, wherever it lives
foreach ($t in @(Get-ScheduledTask)) {
    $act = (@($t.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
    if ($act -match 'DeviceHealth_|nemesis_url|project\.xml|SystemTemp|MSBuild') {
        Add-Finding 'HIGH' 'Scheduled task action' "$($t.TaskPath)$($t.TaskName)" "Action: $act"
    }
}

# ------------------------------------------------ 5. Hidden admin account and remote access
$nms = Get-LocalUser -Name 'nmsadm'
if ($nms) {
    Add-Finding 'HIGH' 'Hidden admin account' 'nmsadm' ("Enabled: $($nms.Enabled). PasswordLastSet: $($nms.PasswordLastSet). LastLogon: $($nms.LastLogon).")
}

foreach ($u in Get-LocalUser | Where-Object { $_.Enabled -and $_.PasswordLastSet -gt (Get-Date).AddDays(-60) }) {
    Add-Finding 'REVIEW' 'Recent local account' $u.Name "Enabled, password set $($u.PasswordLastSet). Confirm it is expected."
}

$admins = @(Get-LocalGroupMember -Group 'Administrators' | ForEach-Object { $_.Name })
Add-Finding 'INFO' 'Local Administrators' 'Members' ($admins -join ', ')

$rdpDeny = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
if ($rdpDeny -eq 0) {
    Add-Finding 'INFO' 'Remote Desktop' 'Enabled' 'RDP is enabled. The article reports RDP was turned on in one cluster.'
}

$listeners = @(Get-ChildItem -Path 'WSMan:\localhost\Listener')
if ($listeners) {
    Add-Finding 'REVIEW' 'WinRM listeners' 'localhost' (($listeners | ForEach-Object { $_.Keys -join ';' }) -join ' | ')
}

# ------------------------------------------------ 6. Web root tampering and machineKey
$webRoots = @("$sys\inetpub")
if (Get-Module -ListAvailable -Name WebAdministration) {
    Import-Module WebAdministration
    $webRoots += @(Get-Website | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) })
}
$webRoots = @($webRoots | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)

# The article: default.aspx renamed to defauIt.aspx (capital I). Match the exact on-disk name.
foreach ($r in Get-ChildItem -Path $webRoots -Recurse -Force -File -Filter 'defau*.aspx' | Where-Object { $_.Name -cmatch '^defauIt\.aspx$' }) {
    Add-Finding 'HIGH' 'Renamed default page' $r.FullName 'Name matches the article: default.aspx renamed to defauIt.aspx.'
}

# machineKey in config files. The article says attackers read these values to forge ViewState.
foreach ($m in Get-ChildItem -Path $webRoots -Recurse -Force -File -Filter 'web.config' | Select-String -Pattern '<machineKey' -List) {
    Add-Finding 'REVIEW' 'machineKey present' $m.Path 'Config has a machineKey. After patching, rotate it on every server in the farm and restart IIS.'
}

# ------------------------------------------------ 7. Process chain under w3wp.exe
$w3Pids = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
foreach ($k in $procs | Where-Object { $w3Pids -contains $_.ParentProcessId }) {
    if ($k.Name -in @('MSBuild.exe', 'vbc.exe', 'csc.exe')) {
        Add-Finding 'HIGH' 'w3wp child process' "$($k.Name) (PID $($k.ProcessId))" "Parent w3wp.exe PID $($k.ParentProcessId). Command: $($k.CommandLine). The article calls w3wp starting MSBuild a high-fidelity sign of compromise."
    }
    elseif ($k.Name -in @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'certutil.exe', 'mshta.exe', 'rundll32.exe', 'wscript.exe', 'cscript.exe')) {
        Add-Finding 'REVIEW' 'w3wp child process' "$($k.Name) (PID $($k.ProcessId))" "Parent w3wp.exe PID $($k.ParentProcessId). Command: $($k.CommandLine)"
    }
}

# Tooling named in the article: TDGate / td-agent, FinalNimAgent, certutil downloads
foreach ($p in $procs | Where-Object { $_.CommandLine -match 'TDGate|td-agent|FinalNim|nemesis_url|DeviceHealth_' }) {
    Add-Finding 'HIGH' 'Known tooling' "$($p.Name) (PID $($p.ProcessId))" "Command: $($p.CommandLine)"
}
foreach ($p in $procs | Where-Object { $_.Name -eq 'certutil.exe' -and $_.CommandLine -match '-urlcache|-split' }) {
    Add-Finding 'REVIEW' 'certutil download' "certutil.exe (PID $($p.ProcessId))" "Command: $($p.CommandLine)"
}

# ------------------------------------------------ 8. Attacker infrastructure
$iocIps = @('198.211.104.54', '168.144.137.247')
foreach ($c in Get-NetTCPConnection | Where-Object { $iocIps -contains $_.RemoteAddress }) {
    Add-Finding 'HIGH' 'IOC connection' "$($c.RemoteAddress):$($c.RemotePort)" "State: $($c.State). Owning PID: $($c.OwningProcess)."
}

# ------------------------------------------------ 9. IIS logs (last 30 days)
# The article: exploitation can succeed even when IIS logs HTTP 500, so do not filter on status.
$logRoot = "$sys\inetpub\logs\LogFiles"
if (Test-Path $logRoot) {
    $logs = @(Get-ChildItem -Path $logRoot -Recurse -Force -File -Filter '*.log' |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) })
    $hits = @($logs | Select-String -Pattern '/\.\.\./|/\(X\(|WinSxS')
    foreach ($g in $hits | Group-Object -Property Path) {
        $sample = @($g.Group | Select-Object -First 2 | ForEach-Object { $_.Line.Substring(0, [Math]::Min(200, $_.Line.Length)) })
        Add-Finding 'REVIEW' 'IIS log pattern' $g.Name ("$($g.Count) matching line(s). Sample: " + ($sample -join ' || '))
    }
}

# ------------------------------------------------ Output
Write-Host ''
Write-Host "Host:    $env:COMPUTERNAME"
Write-Host "Scanned: $(Get-Date -Format s)"
Write-Host ''

if ($findings.Count -eq 0) {
    Write-Host 'No indicators from the article were found. This does not prove the host is clean.'
}
else {
    $sorted = $findings | Sort-Object @{ Expression = { switch ($_.Severity) { 'HIGH' { 0 } 'REVIEW' { 1 } default { 2 } } } }
    $sorted | Format-Table Severity, Area, Item -AutoSize -Wrap
    $sorted | Format-List Severity, Area, Item, Detail
}

# Return the objects so they can be piped to Export-Csv, for example.
$findings

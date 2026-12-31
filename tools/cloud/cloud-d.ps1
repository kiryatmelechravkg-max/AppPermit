# Cloud round D: what an AppContainer enforces natively (files, registry, processes, devices) compared with an ordinary process of the same user.
# Measures only; the permission model for ordinary programs (no container) needs a driver and is not tested here. No global policy is changed.
param([Parameter(Mandatory)][string]$OutDir, [string]$Pub = 'C:\mg-pub', [string]$MgWfp = 'C:\mgwfp-bin\MgWfp.exe')
$root = 'C:\mg-cloud'; $wroot = 'C:\mg-test-wfp-cloud'; $acName = 'mg.cloud.d'; $taskName = 'MgCloudDStart'
. "$PSScriptRoot\common.ps1"
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class CProf {
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int CreateAppContainerProfile(string n, string d, string desc, IntPtr caps, uint cc, out IntPtr sid);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeriveAppContainerSidFromAppContainerName(string n, out IntPtr sid);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeleteAppContainerProfile(string n);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool ConvertSidToStringSid(IntPtr sid, out string s);
}
'@
$INET = 'S-1-15-3-1'; $PRIV = 'S-1-15-3-3'; $script:acSid = $null; $script:seq = 0; $script:launcherPid = 0; $profDir = "$env:USERPROFILE\mg-d-probe"; $winTemp = 'C:\Windows\Temp\mg-d-probe'
$exSess = (Get-Process explorer -ErrorAction SilentlyContinue | Select-Object -First 1).SessionId; if ($null -eq $exSess) { $exSess = 1 }
function Parse($t) { try { return ($t | ConvertFrom-Json) } catch { return $null } }
function AcReq($tag, $caps, $exe, $argStr, [int]$wait = 20000, [uint32]$opts = 0, [uint32]$jobLimit = 0, $sid = $null, [switch]$noStdout) {
  $script:seq++; $id = ('{0:D3}-{1}' -f $script:seq, $tag); $of = "$root\out\$id.txt"
  if (-not $sid) { $sid = $script:acSid }
  $req = [ordered]@{ id = $id; mgRoots = "$root;$profDir;$winTemp"; sid = $sid; caps = @($caps); cmd = "$exe $argStr".Trim(); waitMs = $wait; stdout = $(if ($noStdout) { '' } else { $of }); flags = 0x08000000; opts = $opts; jobLimit = $jobLimit }
  ($req | ConvertTo-Json) | Out-File "$root\req\$id.tmp" -Encoding ascii; Move-Item "$root\req\$id.tmp" "$root\req\$id.req.json" -Force
  $t0 = [Diagnostics.Stopwatch]::StartNew(); $rf = "$root\resp\$id.resp.json"
  for ($i = 0; $i -lt (($wait / 100) + 300) -and -not (Test-Path $rf); $i++) { Start-Sleep -Milliseconds 100 }
  $ms = $t0.ElapsedMilliseconds; $resp = if (Test-Path $rf) { Parse (Get-Content $rf -Raw) } else { $null }
  $txt = if (Test-Path $of) { (Get-Content $of -Raw) } else { '' }
  Copy-Item $of "$OutDir\raw\$id.out.txt" -ErrorAction SilentlyContinue; if ($resp) { Copy-Item $rf "$OutDir\raw\$id.resp.json" -ErrorAction SilentlyContinue }
  [pscustomobject]@{ Id = $id; Resp = $resp; Ok = [bool]($resp -and $resp.ok); Raw = $txt; J = (Parse $txt); Ms = $ms }
}
function Short($s, $n = 220) { $s = ($s -replace '\s+', ' ').Trim(); if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }
function StartLauncher {
  Remove-Item "$root\launcher.started", "$root\launcher.stopped", "$root\stop" -ErrorAction SilentlyContinue
  & schtasks.exe /run /tn $taskName 2>&1 | Out-Null
  for ($i = 0; $i -lt 300 -and -not (Test-Path "$root\launcher.started"); $i++) { Start-Sleep -Milliseconds 100 }
  if (Test-Path "$root\launcher.started") { $script:launcherPid = [int]([regex]::Match((Get-Content "$root\launcher.started" -Raw), 'pid=(\d+)').Groups[1].Value); return $true } else { return $false }
}
function LAlive { [bool](Get-Process -Id $script:launcherPid -ErrorAction SilentlyContinue) }
function PAlive($procId) { [bool]($procId -and (Get-Process -Id $procId -ErrorAction SilentlyContinue)) }

$base = Snapshot; EnvLine $base
$env:MG_TEST_ROOTS = "$root;$profDir;$winTemp"
function Plain($exe, $argStr) { $t = (& cmd.exe /c "`"$exe`" $argStr 2>&1" | Out-String); [pscustomobject]@{ Raw = $t; J = (Parse $t) } }
function Allowed($r) { [bool]($r.Ok -ne $false -and $r.J -and $r.J.success -eq $true) }
function Obs2($r) { if (-not $r.J) { return "NO-OUTPUT launch=$($r.Resp.raw) raw=[$(Short $r.Raw 100)]" }; "success=$($r.J.success) win32=$($r.J.win32Error) name=$($r.J.errorName)" }
try {
  if ($base.ours -ne 0) { throw 'baseline not clean' }
  Layout
  foreach ($d in "$root\req", "$root\resp", "$root\out", "$root\scripts", "$root\secret", "$root\ro", $profDir, $winTemp) { New-Item -ItemType Directory -Force $d | Out-Null }
  foreach ($f in "$root\ro\r.txt", "$root\secret\s.txt", "$profDir\p.txt", "$winTemp\w.txt") { Set-Content $f 'probe' -Encoding ascii }
  Copy-Item "$PSScriptRoot\..\research\lt-launcher.ps1", "$PSScriptRoot\..\research\lt-start.ps1" "$root\scripts" -Force
  [void][CProf]::DeleteAppContainerProfile($acName)
  $sidp = [IntPtr]::Zero; $hr = [CProf]::CreateAppContainerProfile($acName, $acName, 'AppPermit cloud round D', [IntPtr]::Zero, 0, [ref]$sidp)
  if ($hr -ne 0) { [void][CProf]::DeriveAppContainerSidFromAppContainerName($acName, [ref]$sidp) }
  $s = ''; [void][CProf]::ConvertSidToStringSid($sidp, [ref]$s); $script:acSid = $s; $acSid = $s
  Say 'container profile' 'INFO' "name=$acName sid=$acSid"
  icacls $root /grant "*${acSid}:(OI)(CI)RX" | Out-Null; icacls "$root\out" /grant "*${acSid}:(OI)(CI)M" | Out-Null
  icacls "$root\secret" /inheritance:r /grant "$($env:USERNAME):(OI)(CI)F" /grant 'SYSTEM:(OI)(CI)F' | Out-Null
  $winTempAcl = ((icacls "$winTemp\w.txt" | Out-String) -replace '\s+', ' ').Trim(); $winTempAcGrants = [bool]($winTempAcl -match 'APPLICATION PACKAGES' -or $winTempAcl -match [regex]::Escape($acSid))
  Say 'acl of C:\Windows\Temp test file (expectation for D1 "read file in C:\Windows\Temp" is derived from it: first run assumed DENY and measured ALLOW; the ACL explains why)' 'INFO' "grantsApplicationPackages=$winTempAcGrants acl=$winTempAcl"
  Say 'acl layout' 'INFO' "out=AC modify; ro=AC read+execute (inherited from root); secret=user+SYSTEM only; profile dir=$profDir (default user ACL, no AC grant); windows temp dir=$winTemp (default Temp ACL, no AC grant)"
  @{ Session = $exSess; Launcher = "$root\scripts\lt-launcher.ps1"; Root = $root; Result = "$root\start.result" } | ConvertTo-Json | Out-File "$root\start-args.json" -Encoding ascii
  & schtasks.exe /create /tn $taskName /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $root\scripts\lt-start.ps1 -ArgsFile $root\start-args.json" /sc once /st 00:00 /ru SYSTEM /f 2>&1 | Out-Null
  if (-not (StartLauncher)) { throw 'launcher did not start' }
  $pa = "$root\bin\ProbeApp.exe"

  # ---------------- D1 files: container vs ordinary process (same user, same files)
  $f = @(
    @('read granted read-only dir', "file read --path $root\ro\r.txt", $true), @('create in read-only dir', "file create --path $root\ro\new.txt", $false), @('delete in read-only dir', "file delete --path $root\ro\r.txt", $false),
    @('create in AC-modify dir', "file create --path $root\out\new-d.txt", $true), @('read user-only dir (secret)', "file read --path $root\secret\s.txt", $false),
    @('read file in user profile', "file read --path $profDir\p.txt", $false), @('create file in user profile', "file create --path $profDir\new.txt", $false),
    @('read file in C:\Windows\Temp', "file read --path $winTemp\w.txt", $winTempAcGrants), @('create file in C:\Windows\Temp', "file create --path $winTemp\new.txt", $false))
  foreach ($t in $f) {
    $ac = AcReq 'f' @() $pa $t[1] 20000 1; $pl = Plain $pa $t[1]
    $acOk = Allowed $ac; $plOk = [bool]($pl.J -and $pl.J.success -eq $true)
    Say "D1 file: $($t[0]) | container expected $(if ($t[2]) { 'ALLOW' } else { 'DENY' })" $(if ($ac.J -and ($acOk -eq $t[2])) { 'PASS' } else { 'FAIL' }) "container: $(Obs2 $ac) | ordinary process (control): success=$plOk"
  }
  # the control column above is also the finding: an ordinary process of the same user is not restricted by anything we control without a driver

  # ---------------- D2 registry
  $rg = @(
    @('read HKLM CurrentVersion ProductName', 'regx read --hive HKLM --path "SOFTWARE\Microsoft\Windows NT\CurrentVersion" --name ProductName', $null),
    @('write HKCU\Software\MgCloudTest', 'regx write --hive HKCU --path "Software\MgCloudTest" --name v --value x', $false),
    @('write HKLM\SOFTWARE\MgCloudTest', 'regx write --hive HKLM --path "SOFTWARE\MgCloudTest" --name v --value x', $false),
    @('read HKCU Run key (user persistence location)', 'regx read --hive HKCU --path "Software\Microsoft\Windows\CurrentVersion\Run"', $null))
  foreach ($t in $rg) {
    $ac = AcReq 'r' @() $pa $t[1] 20000 1; $pl = Plain $pa $t[1]; $plOk = [bool]($pl.J -and $pl.J.success -eq $true)
    if ($null -eq $t[2]) { Say "D2 registry: $($t[0])" 'INFO' "container: $(Obs2 $ac) | ordinary process: success=$plOk" }
    else { Say "D2 registry: $($t[0]) | container expected DENY" $(if ($ac.J -and ((Allowed $ac) -eq $t[2])) { 'PASS' } else { 'FAIL' }) "container: $(Obs2 $ac) | ordinary process (control): success=$plOk" }
  }
  Remove-Item 'HKCU:\Software\MgCloudTest' -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item 'HKLM:\SOFTWARE\MgCloudTest' -Recurse -Force -ErrorAction SilentlyContinue

  # ---------------- D3 processes
  $ex = (Get-Process explorer | Select-Object -First 1).Id
  foreach ($t in @(@('query-limited (0x1000) on explorer.exe (same user, medium integrity, not a container)', $ex, '1000'), @('terminate (0x1) on explorer.exe', $ex, '1'), @('read memory (0x10) on the launcher process', $script:launcherPid, '10'))) {
    $ac = AcReq 'p' @() $pa "proc open --pid $($t[1]) --rights $($t[2])" 20000 1; $pl = Plain $pa "proc open --pid $($t[1]) --rights $($t[2])"
    Say "D3 process: container OpenProcess $($t[0]) | expected DENY" $(if ($ac.J -and -not (Allowed $ac)) { 'PASS' } else { 'FAIL' }) "container: $(Obs2 $ac) | ordinary process (control): success=$([bool]($pl.J -and $pl.J.success -eq $true))"
  }
  # peer in the same container
  $peer = AcReq 'peer' @() 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' '-NoProfile -Command Start-Sleep 25' 1500 0
  $pp = $peer.Resp.childPid; $pr = AcReq 'p-peer' @() $pa "proc open --pid $pp --rights 1000" 20000 1
  Say 'D3 process: container OpenProcess(query-limited) on a PEER process of the same container' 'INFO' "peerPid=$pp $(Obs2 $pr)"
  if ($pp) { Stop-Process -Id $pp -Force -ErrorAction SilentlyContinue }

  # ---------------- D4 devices / raw access
  foreach ($t in @(@('\\.\PhysicalDrive0 (raw disk read)', '\\.\PhysicalDrive0'), @('\\.\C: (raw volume read)', '\\.\C:'))) {
    $ac = AcReq 'd' @() $pa "dev open --path $($t[1])" 20000 1; $pl = Plain $pa "dev open --path $($t[1])"
    Say "D4 device: container open $($t[0]) | expected DENY" $(if ($ac.J -and -not (Allowed $ac)) { 'PASS' } else { 'FAIL' }) "container: $(Obs2 $ac) | ordinary elevated process (control): success=$([bool]($pl.J -and $pl.J.success -eq $true)) $(if ($pl.J) { 'win32=' + $pl.J.win32Error })"
  }

  # ---------------- D5 classification (what each mechanism does, from the measurements above and the design)
  Say 'D5 matrix: files, container programs' 'INFO' 'ENFORCED natively by the OS for programs launched inside an AppContainer (D1). Granularity = ACL grants to the container SID per folder/file.'
  Say 'D5 matrix: registry, container programs' 'INFO' 'ENFORCED natively for writes (D2); reads follow the default ACLs. Granularity = key ACLs for the container SID.'
  Say 'D5 matrix: process access, container programs' 'INFO' 'ENFORCED natively against non-container processes of the same user (D3).'
  Say 'D5 matrix: devices/raw disk, container programs' 'INFO' 'ENFORCED natively (D4). Device classes such as camera/microphone are capability-gated: NOT TESTED (no such hardware on runners).'
  Say 'D5 matrix: files/registry/processes for ORDINARY programs (no container)' 'INFO' 'NOT ENFORCED: the control column shows an ordinary process of the same user is allowed everything the user is. Per-program rules would need a driver (file-system minifilter, registry and process callbacks) - NOT TESTED, NOT STARTED.'
  Say 'D5 matrix: execution control (AppLocker / WDAC / SRP)' 'NOT TESTED' 'Built-in per-program execution rules exist, but enabling them is a machine-wide policy change (not done in CI), AppLocker enforcement depends on the Windows edition, and neither restricts what an allowed program does afterwards.'
}
catch { Say 'EXCEPTION' 'FAIL' ($_.Exception.Message + ' @ line ' + $_.InvocationInfo.ScriptLineNumber) }
finally {
  Finish $base {
    New-Item "$root\stop" -ItemType File -Force | Out-Null; Start-Sleep -Milliseconds 800
    if ($script:launcherPid -gt 0) { Stop-Process -Id $script:launcherPid -Force -ErrorAction SilentlyContinue }
    Copy-Item "$root\out\*.txt" "$OutDir\raw\" -ErrorAction SilentlyContinue
    & schtasks.exe /delete /tn $taskName /f 2>&1 | Out-Null; [void][CProf]::DeleteAppContainerProfile($acName)
    icacls "$root\secret" /reset /T 2>&1 | Out-Null
    Remove-Item $profDir, $winTemp -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item 'HKCU:\Software\MgCloudTest', 'HKLM:\SOFTWARE\MgCloudTest' -Recurse -Force -ErrorAction SilentlyContinue
    $mapKey = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\$($script:acSid)"
    Say 'S7 scheduled task, AppContainer profile, test dirs and test registry keys removed' $(if (-not (& schtasks.exe /query /tn $taskName 2>$null) -and $script:acSid -and -not (Test-Path $mapKey) -and -not (Test-Path $profDir) -and -not (Test-Path $winTemp) -and -not (Test-Path 'HKCU:\Software\MgCloudTest') -and -not (Test-Path 'HKLM:\SOFTWARE\MgCloudTest')) { 'PASS' } else { 'FAIL' }) "mappingPresent=$(Test-Path $mapKey)"
  }
}

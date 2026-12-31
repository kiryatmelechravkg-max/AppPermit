# Cloud round C: Launcher + AppContainer behaviour. Launcher chain = SYSTEM scheduled task -> user-session launcher -> CreateProcessW + SECURITY_CAPABILITIES.
# Measures failure handling, token properties, child inheritance, handle leakage (before/after PROC_THREAD_ATTRIBUTE_HANDLE_LIST), timeout cleanup,
# job-based child blocking, launcher-crash cleanup, launch repetition (leaks/latency) and a list of real programs. No loopback exemption, no firewall change.
param([Parameter(Mandatory)][string]$OutDir, [string]$Pub = 'C:\mg-pub', [string]$MgWfp = 'C:\mgwfp-bin\MgWfp.exe')
$root = 'C:\mg-cloud'; $wroot = 'C:\mg-test-wfp-cloud'; $acName = 'mg.cloud.c'; $taskName = 'MgCloudCStart'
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
$INET = 'S-1-15-3-1'; $PRIV = 'S-1-15-3-3'; $script:acSid = $null; $script:seq = 0; $script:launcherPid = 0
$exSess = (Get-Process explorer -ErrorAction SilentlyContinue | Select-Object -First 1).SessionId; if ($null -eq $exSess) { $exSess = 1 }
function Parse($t) { try { return ($t | ConvertFrom-Json) } catch { return $null } }
function AcReq($tag, $caps, $exe, $argStr, [int]$wait = 20000, [uint32]$opts = 0, [uint32]$jobLimit = 0, $sid = $null, [switch]$noStdout) {
  $script:seq++; $id = ('{0:D3}-{1}' -f $script:seq, $tag); $of = "$root\out\$id.txt"
  if (-not $sid) { $sid = $script:acSid }
  $req = [ordered]@{ id = $id; sid = $sid; caps = @($caps); cmd = "$exe $argStr".Trim(); waitMs = $wait; stdout = $(if ($noStdout) { '' } else { $of }); flags = 0x08000000; opts = $opts; jobLimit = $jobLimit }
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
try {
  if ($base.ours -ne 0) { throw 'baseline not clean' }
  Layout
  foreach ($d in "$root\req", "$root\resp", "$root\out", "$root\scripts", "$root\secret") { New-Item -ItemType Directory -Force $d | Out-Null }
  Copy-Item "$PSScriptRoot\..\research\lt-launcher.ps1", "$PSScriptRoot\..\research\lt-start.ps1" "$root\scripts" -Force
  [void][CProf]::DeleteAppContainerProfile($acName)
  $sidp = [IntPtr]::Zero; $hr = [CProf]::CreateAppContainerProfile($acName, $acName, 'AppPermit cloud round C', [IntPtr]::Zero, 0, [ref]$sidp)
  if ($hr -ne 0) { [void][CProf]::DeriveAppContainerSidFromAppContainerName($acName, [ref]$sidp) }
  $s = ''; [void][CProf]::ConvertSidToStringSid($sidp, [ref]$s); $script:acSid = $s; $acSid = $s
  Say 'container profile' 'INFO' "name=$acName sid=$acSid createHr=0x$('{0:X}' -f $hr)"
  icacls $root /grant "*${acSid}:(OI)(CI)RX" | Out-Null; icacls "$root\out" /grant "*${acSid}:(OI)(CI)M" | Out-Null
  # a program the container must NOT be able to run: ACL removes all inheritance, only the current user and SYSTEM may read
  Copy-Item "$root\bin\TokenDump.exe" "$root\secret\Secret.exe" -Force
  icacls "$root\secret" /inheritance:r /grant "$($env:USERNAME):(OI)(CI)F" /grant 'SYSTEM:(OI)(CI)F' | Out-Null

  @{ Session = $exSess; Launcher = "$root\scripts\lt-launcher.ps1"; Root = $root; Result = "$root\start.result" } | ConvertTo-Json | Out-File "$root\start-args.json" -Encoding ascii
  & schtasks.exe /create /tn $taskName /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $root\scripts\lt-start.ps1 -ArgsFile $root\start-args.json" /sc once /st 00:00 /ru SYSTEM /f 2>&1 | Out-Null
  $up = StartLauncher
  $own = if ($up) { (Get-CimInstance Win32_Process -Filter "ProcessId=$($script:launcherPid)" | Invoke-CimMethod -MethodName GetOwner) } else { $null }
  Say 'C0 launcher started by a SYSTEM task runs as the interactive user in the user session' $(if ($up -and "$($own.Domain)\$($own.User)" -ne 'NT AUTHORITY\SYSTEM' -and (Get-Process -Id $script:launcherPid).SessionId -eq $exSess) { 'PASS' } else { 'FAIL' }) "owner=$($own.Domain)\$($own.User) session=$((Get-Process -Id $script:launcherPid -ErrorAction SilentlyContinue).SessionId) explorerSession=$exSess"
  if (-not $up) { throw 'launcher did not start' }
  $td = "$root\bin\TokenDump.exe"; $pa = "$root\bin\ProbeApp.exe"

  # ---------------- C1 failure handling: the launcher must report the error and keep serving
  $f1 = AcReq 'bad-container-sid' @() $td '' 8000 0 0 'garbage'
  Say 'C1a invalid container SID is refused with an error, no process' $(if (-not $f1.Ok -and $f1.Resp.step) { 'PASS' } else { 'FAIL' }) "step=$($f1.Resp.step) win32=$($f1.Resp.win32)"
  $f2 = AcReq 'bad-cap-sid' @('not-a-sid') $td '' 8000
  Say 'C1b invalid capability SID is refused with an error, no process' $(if (-not $f2.Ok -and $f2.Resp.step) { 'PASS' } else { 'FAIL' }) "step=$($f2.Resp.step) win32=$($f2.Resp.win32)"
  $f3 = AcReq 'missing-exe' @() "$root\bin\DoesNotExist.exe" '' 8000
  Say 'C1c nonexistent program is refused with an error' $(if (-not $f3.Ok -and $f3.Resp.step) { 'PASS' } else { 'FAIL' }) "step=$($f3.Resp.step) win32=$($f3.Resp.win32)"
  $f4 = AcReq 'secret-exe' @() "$root\secret\Secret.exe" '' 8000
  Say 'C1d program the container has no read access to does not run' $(if ((-not $f4.Ok) -or ($f4.Ok -and -not $f4.J)) { 'PASS' } else { 'FAIL' }) "launchOk=$($f4.Ok) step=$($f4.Resp.step) win32=$($f4.Resp.win32) exit=$($f4.Resp.exitCode) out=[$(Short $f4.Raw 120)]"
  $f5 = AcReq 'empty-cmd' @() '' '' 8000
  Say 'C1e empty command line is refused with an error' $(if (-not $f5.Ok) { 'PASS' } else { 'FAIL' }) "launchOk=$($f5.Ok) step=$($f5.Resp.step) win32=$($f5.Resp.win32)"
  $ok = AcReq 'after-failures' @() $td ''
  Say 'C1f launcher still alive and serving after five failed requests' $(if ((LAlive) -and $ok.Ok -and $ok.J.isAppContainer -eq 1) { 'PASS' } else { 'FAIL' }) "alive=$(LAlive) launchOk=$($ok.Ok)"

  # ---------------- C2 token properties
  $t0 = AcReq 'tok-nocap' @() $td ''; $t1 = AcReq 'tok-inet' @($INET) $td ''; $t2 = AcReq 'tok-inet-priv' @($INET, $PRIV) $td ''
  $caps = { param($t) (@($t.J.capabilities | ForEach-Object { $_.sid }) | Sort-Object) -join ',' }
  Say 'C2a token is an AppContainer token with our SID, Low integrity' $(if ($t0.J.isAppContainer -eq 1 -and $t0.J.appContainerSid -eq $acSid -and $t0.J.integritySid -eq 'S-1-16-4096') { 'PASS' } else { 'FAIL' }) "isAC=$($t0.J.isAppContainer) sid=$($t0.J.appContainerSid) integrity=$($t0.J.integritySid) tokenType=$($t0.J.tokenType)"
  Say 'C2b requested capabilities are exactly those in the token (none / internetClient / internetClient+privateNetwork)' $(if ((& $caps $t0) -eq '' -and (& $caps $t1) -eq $INET -and (& $caps $t2) -eq (($INET, $PRIV | Sort-Object) -join ',')) { 'PASS' } else { 'FAIL' }) "none=[$(& $caps $t0)] inet=[$(& $caps $t1)] inet+priv=[$(& $caps $t2)]"
  Say 'C2c container process runs in the interactive session, same user SID as the launcher' $(if ($t0.J.processSessionId -eq $exSess -and $t0.J.userSid -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { 'PASS' } else { 'FAIL' }) "processSession=$($t0.J.processSessionId) explorerSession=$exSess userSid=$($t0.J.userSid)"
  $admGrp = @($t0.J.groups | Where-Object { $_.sid -eq 'S-1-5-32-544' }); $adm = if ($admGrp.Count) { $admGrp[0].attrs } else { 'absent' }
  Say 'C2d MEASUREMENT: the CI user is an elevated admin; token elevated flag and Administrators group attrs inside the container' 'INFO' "elevated=$($t0.J.elevated) administratorsGroupAttrs=$adm (access checks still require the AppContainer SID; for a non-admin product user this is not expected to apply and is NOT TESTED here)"

  # ---------------- C3 child inheritance
  $c3 = AcReq 'child-of-ac' @() $pa "net child --exe $td" 25000
  $co = [string]$c3.J.extra.childOutput
  Say 'C3 a program started by the container program is itself in the same AppContainer' $(if ($co -match '"isAppContainer":1' -and $co -match [regex]::Escape($acSid)) { 'PASS' } else { 'FAIL' }) "childOutput=[$(Short $co 300)]"

  # ---------------- C4 handle leakage into the container child (current launcher behaviour vs. handle list)
  $h0 = AcReq 'handles-default' @() $pa 'net handles' 20000 0
  $h1 = AcReq 'handles-handlelist' @() $pa 'net handles' 20000 1
  Say 'C4a MEASUREMENT: inheritable non-standard handles in the container child with the original launcher (bInheritHandles=true, no handle list)' 'INFO' "nonStd=$($h0.J.extra.nonStdInheritable) list=[$($h0.J.extra.inheritable)]"
  $leakTypes = [regex]'^\d+:(File|Process|Thread|Token|Job|Key|Section|Mutant|Semaphore|Port|ALPC Port)$'
  $h1left = @(([string]$h1.J.extra.inheritable) -split ',' | Where-Object { $_ -and $_ -notmatch ':std$' -and $leakTypes.IsMatch($_) })
  Say 'C4b with PROC_THREAD_ATTRIBUTE_HANDLE_LIST no file/process/thread/token/job/key/section/mutex/port handle of the launcher is inherited (criterion refined after run 2: the CLR itself holds one inheritable handle of another type; remaining types are listed)' $(if ($h1.Ok -and $h1left.Count -eq 0) { 'PASS' } else { 'FAIL' }) "nonStd=$($h1.J.extra.nonStdInheritable) list=[$($h1.J.extra.inheritable)] launchRaw=$($h1.Resp.raw)"

  # ---------------- C5 timeout cleanup
  $w0 = AcReq 'timeout-keep' @() 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' '-NoProfile -Command Start-Sleep 60' 2000 0
  $alive0 = PAlive $w0.Resp.childPid
  Say 'C5a MEASUREMENT: original launcher leaves the container child running after its wait expires' 'INFO' "waitResult=$($w0.Resp.waitResult) childAliveAfterResponse=$alive0"
  if ($alive0) { Stop-Process -Id $w0.Resp.childPid -Force -ErrorAction SilentlyContinue }
  $w1 = AcReq 'timeout-kill' @() 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' '-NoProfile -Command Start-Sleep 60' 2000 2
  Say 'C5b with killOnTimeout the container child is gone when the wait expires' $(if ($w1.Ok -and $w1.Resp.killedOnTimeout -and -not (PAlive $w1.Resp.childPid)) { 'PASS' } else { 'FAIL' }) "waitResult=$($w1.Resp.waitResult) killed=$($w1.Resp.killedOnTimeout) alive=$(PAlive $w1.Resp.childPid)"

  # ---------------- C6 job-based child blocking (policy: "this program may not start other programs")
  $j0 = AcReq 'jobblock-control' @() $pa "net child --exe C:\Windows\System32\whoami.exe" 20000 4 0
  $j1 = AcReq 'jobblock-limit1' @() $pa "net child --exe C:\Windows\System32\whoami.exe" 20000 12 1
  Say 'C6a control: with a job that has no process limit the container program can start a child' $(if ($j0.J.success -eq $true -and $j0.J.extra.childExit -eq 0) { 'PASS' } else { 'FAIL' }) "success=$($j0.J.success) childExit=$($j0.J.extra.childExit) launch=$($j0.Resp.raw)"
  Say 'C6b with ActiveProcessLimit=1 the container program cannot start a child process' $(if ($j1.Ok -and $j1.J.success -eq $false -and $null -eq $j1.J.extra.childExit) { 'PASS' } else { 'FAIL' }) "success=$($j1.J.success) error=$($j1.J.errorName) msg=$(Short $j1.J.message 120) launch=$($j1.Resp.raw)"
  $j2 = AcReq 'jobblock-no-cmd' @() $pa "net child --exe C:\Windows\System32\cmd.exe --args `"/c echo x`"" 20000 12 1
  Say 'C6c the same limit also stops the cmd.exe route' $(if ($j2.Ok -and $j2.J.success -eq $false) { 'PASS' } else { 'FAIL' }) "success=$($j2.J.success) msg=$(Short $j2.J.message 120)"

  # ---------------- C7 repetition: latency and leaks
  $hb = (Get-Process -Id $script:launcherPid).HandleCount; $lat = New-Object Collections.Generic.List[int]; $bad = 0
  for ($i = 0; $i -lt 100; $i++) { $r = AcReq "rep$i" @() $td '' 20000 7; $lat.Add([int]$r.Ms); if (-not ($r.Ok -and $r.J.isAppContainer -eq 1)) { $bad++ } }
  $ha = (Get-Process -Id $script:launcherPid).HandleCount; $srt = @($lat | Sort-Object); $left = @(Get-Process TokenDump -ErrorAction SilentlyContinue).Count
  Say 'C7 100 consecutive launches: all succeeded, no leftover processes, launcher handles stable' $(if ($bad -eq 0 -and $left -eq 0 -and ($ha - $hb) -le 30) { 'PASS' } else { 'FAIL' }) "failed=$bad leftoverProcesses=$left launcherHandles before=$hb after=$ha (criterion chosen by me: growth <= 30)"
  Say 'C7 MEASUREMENT: request-to-response latency incl. 100 ms launcher polling and PowerShell host (ms), n=100, runner VM, not a performance target' 'INFO' "min=$($srt[0]) p50=$($srt[49]) p95=$($srt[94]) max=$($srt[99])"

  # ---------------- C8 real programs inside the container (what works, what does not). No pass/fail: compatibility map input.
  $progs = @(
    @('whoami', 'C:\Windows\System32\whoami.exe', '/user'), @('hostname', 'C:\Windows\System32\hostname.exe', ''), @('ipconfig', 'C:\Windows\System32\ipconfig.exe', ''),
    @('ping-loopback', 'C:\Windows\System32\ping.exe', '-n 1 127.0.0.1'), @('curl-http', 'C:\Windows\System32\curl.exe', '-s -m 5 -o NUL -w %{http_code} http://example.com'),
    @('cmd', 'C:\Windows\System32\cmd.exe', '/c ver'), @('powershell', 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', '-NoProfile -Command "1+1"'),
    @('findstr', 'C:\Windows\System32\findstr.exe', '/?'), @('tasklist', 'C:\Windows\System32\tasklist.exe', ''), @('where', 'C:\Windows\System32\where.exe', 'cmd'))
  foreach ($pg in $progs) { $r = AcReq "prog-$($pg[0])" @($INET) $pg[1] $pg[2] 20000 2; Say "C8 $($pg[0]) inside AppContainer (internetClient)" 'INFO' "launchOk=$($r.Ok) step=$($r.Resp.step) win32=$($r.Resp.win32) exit=$($r.Resp.exitCode) out=[$(Short $r.Raw 140)]" }
  $gn = AcReq 'prog-notepad' @() 'C:\Windows\System32\notepad.exe' '' 4000 2
  Say 'C8 notepad.exe (GUI) inside AppContainer, 4 s then killed by timeout' 'INFO' "launchOk=$($gn.Ok) step=$($gn.Resp.step) win32=$($gn.Resp.win32) exit=$($gn.Resp.exitCode) waitResult=$($gn.Resp.waitResult) (waitResult 258 = still running after 4 s = it started and stayed up)"

  # ---------------- C9 launcher crash: container child must not survive its launcher when KILL_ON_JOB_CLOSE is requested
  $script:seq++; $id = ('{0:D3}-crash' -f $script:seq)
  $req = [ordered]@{ id = $id; sid = $acSid; caps = @(); cmd = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -Command Start-Sleep 118'; waitMs = 90000; stdout = "$root\out\$id.txt"; flags = 0x08000000; opts = 5; jobLimit = 0 }
  ($req | ConvertTo-Json) | Out-File "$root\req\$id.tmp" -Encoding ascii; Move-Item "$root\req\$id.tmp" "$root\req\$id.req.json" -Force
  Start-Sleep -Seconds 4; $pingBefore = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*Start-Sleep 118*' }).Count
  Stop-Process -Id $script:launcherPid -Force; Start-Sleep -Seconds 3
  $pingAfter = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*Start-Sleep 118*' }).Count
  Say 'C9 launcher killed while a container child runs: with KILL_ON_JOB_CLOSE the child dies with it' $(if ($pingBefore -ge 1 -and $pingAfter -eq 0) { 'PASS' } else { 'FAIL' }) "sleepProcessesBefore=$pingBefore after=$pingAfter"
  Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*Start-Sleep 118*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  $re = StartLauncher; $r = if ($re) { AcReq 'after-crash' @() $td '' } else { $null }
  Say 'C9b launcher can be started again after the crash and serves requests' $(if ($re -and $r.Ok) { 'PASS' } else { 'FAIL' }) "restarted=$re launchOk=$($r.Ok)"
  Say 'C10 untested' 'NOT TESTED' 'launcher running as a non-admin interactive user (CI user is an elevated admin), UAC split token, sandboxed Store/UWP programs, Electron/Chromium inside AppContainer, GPU/DirectX apps, file-open broker (PickerHost), COM activation from AppContainer, Windows 10'
}
catch { Say 'EXCEPTION' 'FAIL' ($_.Exception.Message + ' @ line ' + $_.InvocationInfo.ScriptLineNumber) }
finally {
  Finish $base {
    New-Item "$root\stop" -ItemType File -Force | Out-Null; Start-Sleep -Milliseconds 800
    if ($script:launcherPid -gt 0) { Stop-Process -Id $script:launcherPid -Force -ErrorAction SilentlyContinue }
    Copy-Item "$root\out\*.txt" "$OutDir\raw\" -ErrorAction SilentlyContinue
    & schtasks.exe /delete /tn $taskName /f 2>&1 | Out-Null; [void][CProf]::DeleteAppContainerProfile($acName)
    icacls "$root\secret" /reset /T 2>&1 | Out-Null
    $mapKey = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\$($script:acSid)"
    Say 'S7 scheduled task and AppContainer profile removed' $(if (-not (& schtasks.exe /query /tn $taskName 2>$null) -and $script:acSid -and -not (Test-Path $mapKey)) { 'PASS' } else { 'FAIL' }) "mappingPresent=$(Test-Path $mapKey)"
  }
}

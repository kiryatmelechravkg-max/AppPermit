# AppPermit research probes (no drivers). Windows PowerShell 5.1. Every probe cleans up after itself.
# Output lines: <probe> | <check> | PASS/FAIL/INFO | detail. A PASS means "measured as expected", never "assumed".
param([Parameter(Mandatory)][string]$Probe, [Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = 'Continue'
$root = 'C:\mg-research'
New-Item -ItemType Directory -Force $root, $OutDir | Out-Null
$script:Report = Join-Path $OutDir "$Probe.txt"
'' | Out-File $script:Report -Encoding utf8
function Say($check, $status, $detail) {
  $line = "$Probe | $check | $status | $detail"
  Write-Host $line
  Add-Content -Path $script:Report -Value $line -Encoding utf8
}
function RunExe([string]$File, [string]$Arguments, [int]$TimeoutSec = 30) {
  $so = Join-Path $root ('o-' + [guid]::NewGuid().ToString('N') + '.txt'); $se = $so + '.err'
  try {
    $p = Start-Process -FilePath $File -ArgumentList $Arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $so -RedirectStandardError $se
    $null = $p.Handle
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { try { $p.Kill() } catch {}; return @{ Exit = -999; Out = 'TIMEOUT'; Err = '' } }
    $p.WaitForExit()
    return @{ Exit = $p.ExitCode; Out = ((Get-Content $so -Raw -ErrorAction SilentlyContinue) + ''); Err = ((Get-Content $se -Raw -ErrorAction SilentlyContinue) + '') }
  } catch { return @{ Exit = -998; Out = ''; Err = $_.Exception.Message } }
}
function CopyExe($src, $dstDir, $name) { New-Item -ItemType Directory -Force $dstDir | Out-Null; $d = Join-Path $dstDir $name; Copy-Item $src $d -Force; $d }

switch ($Probe) {

'osinfo' {
  $os = Get-CimInstance Win32_OperatingSystem
  Say 'os' 'INFO' "$($os.Caption) build $($os.BuildNumber) arch $($os.OSArchitecture)"
  try { $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
        Say 'deviceguard' 'INFO' "SecurityServicesRunning=$($dg.SecurityServicesRunning -join ',') (2 = HVCI) VBS=$($dg.VirtualizationBasedSecurityStatus)" } catch { Say 'deviceguard' 'INFO' "unavailable: $($_.Exception.Message)" }
  try { Say 'secureboot' 'INFO' "Confirm-SecureBootUEFI=$(Confirm-SecureBootUEFI -ErrorAction Stop)" } catch { Say 'secureboot' 'INFO' "not determinable: $($_.Exception.Message)" }
  try { $b = (bcdedit /enum '{current}' 2>&1 | Out-String) -replace '\s+', ' '; Say 'bcdedit' 'INFO' $b.Substring(0, [Math]::Min(300, $b.Length)) } catch {}
  try { $m = Get-MpComputerStatus -ErrorAction Stop; Say 'defender' 'INFO' "AMServiceEnabled=$($m.AMServiceEnabled) RealTime=$($m.RealTimeProtectionEnabled) Tamper=$($m.IsTamperProtected)" } catch { Say 'defender' 'INFO' "not available: $($_.Exception.Message)" }
  foreach ($s in 'AppIDSvc', 'MpsSvc', 'BFE', 'WinDefend') { $x = Get-Service $s -ErrorAction SilentlyContinue; Say "service-$s" 'INFO' $(if ($x) { "$($x.Status) / $($x.StartType)" } else { 'missing' }) }
  Say 'session' 'INFO' "SessionId=$((Get-Process -Id $PID).SessionId) UserInteractive=$([Environment]::UserInteractive) explorer=$([bool](Get-Process explorer -ErrorAction SilentlyContinue))"
  Say 'interactive-launcher' 'INFO' 'NOT TESTABLE on a CI runner: needs a real interactive logon session (listed as open in the design doc)'
}

'mitigation' {
  $exe = CopyExe "$env:WINDIR\System32\cmd.exe" "$root\mit" 'mgtest.exe'
  try {
    $b = RunExe $exe '/c ping -n 1 127.0.0.1'
    Say 'baseline-child-allowed' $(if ($b.Out -match 'Reply from|Antwort') { 'PASS' } else { 'FAIL' }) "exit=$($b.Exit)"
    Set-ProcessMitigation -Name 'mgtest.exe' -Enable DisallowChildProcessCreation -ErrorAction Stop
    $rb = (Get-ProcessMitigation -Name 'mgtest.exe').ChildProcess.DisallowChildProcessCreation
    Say 'readback' $(if ("$rb" -eq 'ON') { 'PASS' } else { 'FAIL' }) "DisallowChildProcessCreation=$rb"
    $a = RunExe $exe '/c ping -n 1 127.0.0.1'
    $blocked = -not ($a.Out -match 'Reply from|Antwort')
    Say 'child-blocked-by-image-name-policy' $(if ($blocked -and $a.Exit -ne -998) { 'PASS' } else { 'FAIL' }) "exit=$($a.Exit) out=[$(($a.Out + $a.Err).Trim() -replace '\s+',' ')]"
    $other = CopyExe "$env:WINDIR\System32\cmd.exe" "$root\mit2" 'mgtest.exe'
    $o = RunExe $other '/c ping -n 1 127.0.0.1'
    Say 'same-name-other-path-also-restricted' 'INFO' $(if ($o.Out -match 'Reply from') { 'NO: path-specific' } else { 'YES: policy is by image NAME, not path (identity limitation)' })
  } catch { Say 'error' 'FAIL' $_.Exception.Message }
  finally {
    try { Set-ProcessMitigation -Name 'mgtest.exe' -Disable DisallowChildProcessCreation -ErrorAction Stop; Say 'cleanup-disable-cmdlet' 'INFO' "readback=$((Get-ProcessMitigation -Name 'mgtest.exe').ChildProcess.DisallowChildProcessCreation)" } catch { Say 'cleanup-disable-cmdlet' 'INFO' $_.Exception.Message }
    $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\mgtest.exe'
    Say 'ifeo-key-after-disable' 'INFO' "exists=$(Test-Path $ifeo)"
    Remove-Item $ifeo -Recurse -Force -ErrorAction SilentlyContinue
    Say 'ifeo-key-after-registry-delete' 'INFO' "exists=$(Test-Path $ifeo)"
    $r = RunExe $exe '/c ping -n 1 127.0.0.1'
    Say 'after-cleanup-child-allowed' $(if ($r.Out -match 'Reply from') { 'PASS' } else { 'FAIL' }) "exit=$($r.Exit)"
  }
}

'applocker' {
  $blockedDir = "$root\blocked"; $allowedDir = "$root\allowed"
  $b = CopyExe "$env:WINDIR\System32\cmd.exe" $blockedDir 'mgb.exe'
  $a = CopyExe "$env:WINDIR\System32\cmd.exe" $allowedDir 'mga.exe'
  $svc = Get-Service AppIDSvc -ErrorAction SilentlyContinue
  Say 'appidsvc' 'INFO' $(if ($svc) { "$($svc.Status)/$($svc.StartType)" } else { 'missing: AppLocker not available' })
  if (-not $svc) { return }
  $xml = @"
<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled">
<FilePathRule Id="$([guid]::NewGuid())" Name="admins all" Description="" UserOrGroupSid="S-1-5-32-544" Action="Allow"><Conditions><FilePathCondition Path="*"/></Conditions></FilePathRule>
<FilePathRule Id="$([guid]::NewGuid())" Name="everyone windows" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="%WINDIR%\*"/></Conditions></FilePathRule>
<FilePathRule Id="$([guid]::NewGuid())" Name="deny blocked dir" Description="" UserOrGroupSid="S-1-1-0" Action="Deny"><Conditions><FilePathCondition Path="$blockedDir\*"/></Conditions></FilePathRule>
</RuleCollection></AppLockerPolicy>
"@
  $empty = '<AppLockerPolicy Version="1" />'
  try {
    $r0 = RunExe $b '/c echo hi'
    Say 'baseline-blocked-dir-runs' $(if ($r0.Out -match 'hi') { 'PASS' } else { 'FAIL' }) "exit=$($r0.Exit)"
    $xml | Out-File "$root\al.xml" -Encoding unicode
    Set-AppLockerPolicy -XmlPolicy "$root\al.xml" -ErrorAction Stop
    Say 'policy-set' 'PASS' 'Set-AppLockerPolicy (local) accepted'
    Set-Service AppIDSvc -StartupType Manual -ErrorAction SilentlyContinue
    try { Start-Service AppIDSvc -ErrorAction Stop } catch { Say 'start-service' 'INFO' $_.Exception.Message }
    Say 'sc-start' 'INFO' ((sc.exe start appidsvc 2>&1 | Out-String).Trim() -replace '\s+',' ')
    Start-Sleep 3
    Say 'appidsvc-after-start' 'INFO' "$((Get-Service AppIDSvc).Status); appid driver: $((sc.exe query appid 2>&1 | Out-String).Trim() -replace '\s+',' ')"
    try { Say 'effective-policy' 'INFO' "$(([xml](Get-AppLockerPolicy -Effective -Xml)).AppLockerPolicy.RuleCollection.ChildNodes.Count) rule nodes" } catch { Say 'effective-policy' 'INFO' $_.Exception.Message }
    $enforced = $false; $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 45 -and -not $enforced) {
      $r = RunExe $b '/c echo hi' 10
      if (-not ($r.Out -match 'hi')) { $enforced = $true } else { Start-Sleep 3 }
    }
    Say 'deny-rule-enforced' $(if ($enforced) { 'PASS' } else { 'FAIL' }) "after $([int]$sw.Elapsed.TotalSeconds)s; last: exit=$($r.Exit) $(($r.Err + $r.Out).Trim() -replace '\s+',' ')"
    $ra = RunExe $a '/c echo hi'
    Say 'allowed-dir-unaffected' $(if ($ra.Out -match 'hi') { 'PASS' } else { 'FAIL' }) "exit=$($ra.Exit)"
    Say 'scope-note' 'INFO' 'AppLocker rule by path/publisher/hash for EXE only here; Admin allow-all rule exists but explicit deny wins. Edition/SKU limits not evaluated (runner is Server).'
  } catch { Say 'error' 'FAIL' $_.Exception.Message }
  finally {
    try { $empty | Out-File "$root\al0.xml" -Encoding unicode; Set-AppLockerPolicy -XmlPolicy "$root\al0.xml" -ErrorAction Stop } catch { Say 'cleanup-policy' 'FAIL' $_.Exception.Message }
    Stop-Service AppIDSvc -Force -ErrorAction SilentlyContinue
    Start-Sleep 5
    $rc = RunExe $b '/c echo hi'
    Say 'after-cleanup-runs' $(if ($rc.Out -match 'hi') { 'PASS' } else { 'FAIL' }) "exit=$($rc.Exit)"
  }
}

'applocker2' {
  # diagnosis of run 2: policy effective, service + driver running, yet the deny rule did not block. Try: restart service after policy, read AppLocker event log.
  $blockedDir = "$root\blocked"; $b = CopyExe "$env:WINDIR\System32\cmd.exe" $blockedDir 'mgb.exe'
  $xml = @"
<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled">
<FilePathRule Id="$([guid]::NewGuid())" Name="everyone all" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="*"/></Conditions></FilePathRule>
<FilePathRule Id="$([guid]::NewGuid())" Name="deny blocked dir" Description="" UserOrGroupSid="S-1-1-0" Action="Deny"><Conditions><FilePathCondition Path="$blockedDir\*"/></Conditions></FilePathRule>
</RuleCollection></AppLockerPolicy>
"@
  try {
    $xml | Out-File "$root\al2.xml" -Encoding unicode
    Set-AppLockerPolicy -XmlPolicy "$root\al2.xml" -ErrorAction Stop
    Stop-Service AppIDSvc -Force -ErrorAction SilentlyContinue; Start-Sleep 2
    Start-Service AppIDSvc -ErrorAction SilentlyContinue; Start-Sleep 5
    Say 'service' 'INFO' "$((Get-Service AppIDSvc).Status)"
    foreach ($i in 1..3) {
      $r = RunExe $b '/c echo hi' 10
      Say "attempt-$i" $(if ($r.Out -match 'hi') { 'INFO' } else { 'PASS' }) "exit=$($r.Exit) out=[$(($r.Out+$r.Err).Trim())]"
      Start-Sleep 5
    }
    $t = Test-AppLockerPolicy -XmlPolicy "$root\al2.xml" -Path $b -User Everyone -ErrorAction SilentlyContinue
    Say 'test-applockerpolicy' 'INFO' "$(($t | Out-String).Trim() -replace '\s+',' ')"
    try { Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' -MaxEvents 8 -ErrorAction Stop | ForEach-Object { Say 'eventlog' 'INFO' "id=$($_.Id) $($_.Message.Substring(0,[Math]::Min(160,$_.Message.Length)) -replace '\s+',' ')" } } catch { Say 'eventlog' 'INFO' "none/unavailable: $($_.Exception.Message)" }
    Say 'enforcement-registry' 'INFO' "$((reg query 'HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2\Exe' 2>&1 | Out-String).Trim() -replace '\s+',' ')"
  } catch { Say 'error' 'FAIL' $_.Exception.Message }
  finally {
    try { '<AppLockerPolicy Version="1" />' | Out-File "$root\al0.xml" -Encoding unicode; Set-AppLockerPolicy -XmlPolicy "$root\al0.xml" -ErrorAction Stop } catch { Say 'cleanup-policy' 'FAIL' $_.Exception.Message }
    Stop-Service AppIDSvc -Force -ErrorAction SilentlyContinue
  }
}

'launcher' {
  # service-like launch (SYSTEM) into the interactive user session: WTSQueryUserToken + CreateProcessAsUser. Plain launch only (no AppContainer yet).
  $res = "$root\launcher-result.txt"; $sys = "$root\launcher-sys.ps1"; Remove-Item $res -Force -ErrorAction SilentlyContinue
  $sid = (Get-Process explorer -ErrorAction SilentlyContinue | Select-Object -First 1).SessionId
  Say 'target-session' 'INFO' "explorer session=$sid"
  if ($null -eq $sid) { Say 'no-interactive-session' 'INFO' 'explorer not running; cannot test'; return }
  @"
`$ErrorActionPreference = 'Continue'
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class MgL {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct SI { public int cb; public string r; public string desk; public string title; public int x,y,xs,ys,xc,yc,fill,flags; public short show, cb2; public IntPtr r2, hin, hout, herr; }
  [StructLayout(LayoutKind.Sequential)] public struct PI { public IntPtr hp, ht; public int pid, tid; }
  [DllImport("wtsapi32.dll", SetLastError=true)] public static extern bool WTSQueryUserToken(uint s, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool DuplicateTokenEx(IntPtr t, uint a, IntPtr sa, int il, int tt, out IntPtr nt);
  [DllImport("userenv.dll", SetLastError=true)] public static extern bool CreateEnvironmentBlock(out IntPtr e, IntPtr t, bool inh);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CreateProcessAsUser(IntPtr t, string app, string cmd, IntPtr pa, IntPtr ta, bool inh, uint fl, IntPtr env, string cwd, ref SI si, out PI pi);
  public static string Launch(uint session, string cmd) {
    IntPtr tok, dup, env;
    if (!WTSQueryUserToken(session, out tok)) return "WTSQueryUserToken failed " + Marshal.GetLastWin32Error();
    if (!DuplicateTokenEx(tok, 0xF01FF, IntPtr.Zero, 2, 1, out dup)) return "DuplicateTokenEx failed " + Marshal.GetLastWin32Error();
    CreateEnvironmentBlock(out env, dup, false);
    SI si = new SI(); si.cb = Marshal.SizeOf(typeof(SI)); si.desk = "winsta0\\default"; PI pi;
    if (!CreateProcessAsUser(dup, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x400, env, null, ref si, out pi)) return "CreateProcessAsUser failed " + Marshal.GetLastWin32Error();
    return "launched pid " + pi.pid;
  }
}
'@
`$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
"caller=`$me callerSession=`$((Get-Process -Id `$PID).SessionId)" | Out-File '$res' -Encoding utf8
`$cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\mg-research\launcher-child.ps1'
"launch: " + [MgL]::Launch($sid, `$cmd) | Out-File '$res' -Append -Encoding utf8
"@ | Out-File $sys -Encoding utf8
  Remove-Item "$root\launcher-child.txt" -Force -ErrorAction SilentlyContinue
  '"user=$env:USERNAME session=$((Get-Process -Id $PID).SessionId) interactive=$([Environment]::UserInteractive)" | Out-File C:\mg-research\launcher-child.txt -Encoding utf8' | Out-File "$root\launcher-child.ps1" -Encoding utf8
  $tn = 'mg-research-launcher'
  try {
    schtasks /create /tn $tn /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sys" /sc once /st 00:00 /ru SYSTEM /f 2>&1 | Out-Null
    schtasks /run /tn $tn 2>&1 | Out-Null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 60 -and -not (Test-Path "$root\launcher-child.txt")) { Start-Sleep 2 }
    $r = (Get-Content $res -Raw -ErrorAction SilentlyContinue) + ''
    Say 'system-task-output' 'INFO' ($r.Trim() -replace '\s+', ' ')
    $c = (Get-Content "$root\launcher-child.txt" -Raw -ErrorAction SilentlyContinue) + ''
    Say 'child-in-user-session' $(if ($c -match "session=$sid") { 'PASS' } else { 'FAIL' }) "[$(($c).Trim() -replace '\s+',' ')]"
    Say 'note' 'INFO' 'Proves SYSTEM -> user-session launch mechanics only. AppContainer + CreateProcessAsUser not yet tested; a real logged-on user (not CI runneradmin) is still open.'
  } catch { Say 'error' 'FAIL' $_.Exception.Message }
  finally { schtasks /delete /tn $tn /f 2>&1 | Out-Null }
}

'launcher-ac' {
  # SYSTEM task launches cmd.exe inside an AppContainer into the interactive session. Container SID is created by the (admin) user, ACL grants limited to one dir.
  Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class MgProf {
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int CreateAppContainerProfile(string n, string d, string desc, IntPtr caps, uint cc, out IntPtr sid);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeriveAppContainerSidFromAppContainerName(string n, out IntPtr sid);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeleteAppContainerProfile(string n);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool ConvertSidToStringSid(IntPtr sid, out string s);
}
'@
  $sid = (Get-Process explorer -ErrorAction SilentlyContinue | Select-Object -First 1).SessionId
  $name = 'mg.research.launcher'; $dir = "$root\ac"; $res = "$root\launcher-ac-result.txt"
  Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force "$dir\out", "$dir\denied" | Out-Null
  [MgProf]::DeleteAppContainerProfile($name) | Out-Null
  $p = [IntPtr]::Zero; $hr = [MgProf]::CreateAppContainerProfile($name, $name, $name, [IntPtr]::Zero, 0, [ref]$p)
  if ($hr -ne 0) { [void][MgProf]::DeriveAppContainerSidFromAppContainerName($name, [ref]$p) }
  $str = ''; [void][MgProf]::ConvertSidToStringSid($p, [ref]$str)
  Say 'container-sid' 'INFO' "$str (create hr=$hr)"
  try {
    icacls "$dir\out" /grant "*${str}:(OI)(CI)M" | Out-Null
    $cmdline = "C:\Windows\System32\cmd.exe /c ""(echo granted> $dir\out\ok.txt) 2> $dir\out\e1.txt & (echo denied> $dir\denied\no.txt) 2> $dir\out\e2.txt & whoami /groups > $dir\out\g.txt 2> $dir\out\e3.txt & ping -n 1 1.1.1.1 > $dir\out\net.txt 2>&1"""
    $task = 'mg-research-ac'
    @{ Sid = $str; Session = $sid; Result = $res; CmdLine = $cmdline } | ConvertTo-Json | Out-File "$dir\args.json" -Encoding utf8
    Remove-Item "$res.started" -Force -ErrorAction SilentlyContinue
    $tr = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $PSScriptRoot\launcher-ac-sys.ps1 -ArgsFile $dir\args.json"
    schtasks /create /tn $task /tr $tr /sc once /st 00:00 /ru SYSTEM /f 2>&1 | Out-Null
    Remove-Item $res, "$res.helper" -Force -ErrorAction SilentlyContinue
    schtasks /run /tn $task 2>&1 | Out-Null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 90 -and -not (Test-Path "$res.helper")) { Start-Sleep 2 }
    Start-Sleep 3
    Say 'helper-result' 'INFO' (((Get-Content "$res.helper" -Raw -ErrorAction SilentlyContinue) + '').Trim() -replace '\s+', ' ')
    Say 'task-script-started' $(if (Test-Path "$res.started") { 'INFO' } else { 'FAIL' }) "started marker=$(Test-Path "$res.started") task=[$((schtasks /query /tn 'mg-research-ac' /v /fo list 2>&1 | Select-String 'Last Result|Status' | Out-String).Trim() -replace '\s+',' ')]"
    Say 'system-task-output' 'INFO' (((Get-Content $res -Raw -ErrorAction SilentlyContinue) + '').Trim() -replace '\s+', ' ')
    Say 'granted-dir-write' $(if (Test-Path "$dir\out\ok.txt") { 'PASS' } else { 'FAIL' }) "ok.txt exists=$(Test-Path "$dir\out\ok.txt") err=[$(((Get-Content "$dir\out\e1.txt" -Raw -ErrorAction SilentlyContinue) + '').Trim())]"
    Say 'ungranted-dir-write-denied' $(if (-not (Test-Path "$dir\denied\no.txt") -and (Test-Path "$dir\out\ok.txt")) { 'PASS' } else { 'FAIL' }) "no.txt exists=$(Test-Path "$dir\denied\no.txt") err=[$(((Get-Content "$dir\out\e2.txt" -Raw -ErrorAction SilentlyContinue) + '').Trim() -replace '\s+',' ')]"
    $g = (Get-Content "$dir\out\g.txt" -Raw -ErrorAction SilentlyContinue) + ''
    Say 'token-is-appcontainer' $(if ($g -match [regex]::Escape($str) -or $g -match 'S-1-15-2-') { 'PASS' } else { 'FAIL' }) "groups mention container SID=$($g -match 'S-1-15-2-') (first 200: $(($g.Trim() -replace '\s+',' ').Substring(0,[Math]::Min(200,$g.Trim().Length))))"
    Say 'no-capability-no-network' 'INFO' "ping output=[$(((Get-Content "$dir\out\net.txt" -Raw -ErrorAction SilentlyContinue) + '').Trim() -replace '\s+',' ')] (ICMP, not TCP: indicative only)"
  } catch { Say 'error' 'FAIL' $_.Exception.Message }
  finally {
    schtasks /delete /tn 'mg-research-ac' /f 2>&1 | Out-Null
    [void][MgProf]::DeleteAppContainerProfile($name)
    Say 'profile-deleted' 'INFO' 'DeleteAppContainerProfile called'
  }
}

'identity' {
  # publisher/hash identity for rules: what survives copying and modification?
  $dotnet = 'C:\Program Files\dotnet\dotnet.exe'
  $sys = "$env:WINDIR\System32\cmd.exe"
  function Sig($f) { $x = Get-AuthenticodeSignature $f; "$($x.Status)|$($x.SignerCertificate.Subject)" }
  Say 'system32-cmd-in-place' 'INFO' (Sig $sys)
  $copy = CopyExe $sys "$root\id" 'cmdcopy.exe'
  Say 'system32-cmd-copied' 'INFO' "$(Sig $copy) (catalog-signed OS files lose their signature when copied: publisher identity needs catalog-aware verification at the real path)"
  if (Test-Path $dotnet) {
    Say 'dotnet-in-place' 'INFO' (Sig $dotnet)
    $c2 = CopyExe $dotnet "$root\id" 'dotnetcopy.exe'
    Say 'dotnet-copied' 'INFO' "$(Sig $c2) (embedded signature)"
    $h1 = (Get-FileHash $c2 -Algorithm SHA256).Hash
    $bytes = [IO.File]::ReadAllBytes($c2); [IO.File]::WriteAllBytes($c2, $bytes + [byte[]](0, 0, 0, 0))
    $h2 = (Get-FileHash $c2 -Algorithm SHA256).Hash
    Say 'append-bytes-hash-changes' $(if ($h1 -ne $h2) { 'PASS' } else { 'FAIL' }) "sha256 differs=$($h1 -ne $h2)"
    Say 'append-bytes-signature' 'INFO' "$(Sig $c2) (Authenticode status after modifying the file)"
  }
  Say 'path-rule-vs-copy' 'INFO' 'A WFP app-id filter matches the NT path only: a copy or a moved/updated binary at another path is a different identity; hash and publisher need service-side verification and re-application on change.'
}

'stduser' {
  # standard (non-admin) local user creates its own AppContainer profile and launches a process in it (CreateProcessWithLogon route, same session as the runner)
  $u = 'mgstd'; $pw = 'Mg!' + [guid]::NewGuid().ToString('N').Substring(0, 12) + 'aA1'
  $dir = "$root\std"; Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $dir | Out-Null
  Copy-Item "$PSScriptRoot\stduser-child.ps1" "$dir\stduser-child.ps1" -Force
  icacls $dir /grant 'Users:(OI)(CI)M' | Out-Null
  try {
    net user $u $pw /add /y 2>&1 | Out-Null
    Say 'user-created' $(if ($LASTEXITCODE -eq 0) { 'PASS' } else { 'FAIL' }) "net user exit=$LASTEXITCODE"
    $cred = New-Object Management.Automation.PSCredential($u, (ConvertTo-SecureString $pw -AsPlainText -Force))
    $p = Start-Process powershell.exe -Credential $cred -LoadUserProfile -WorkingDirectory $dir -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$dir\stduser-child.ps1", '-Dir', $dir -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit(90000)) { try { $p.Kill() } catch {}; Say 'timeout' 'FAIL' 'child did not finish in 90s' }
    $r = (Get-Content "$dir\std-result.txt" -Raw -ErrorAction SilentlyContinue) + ''
    Say 'child-output' 'INFO' ($r.Trim() -replace '\s+', ' ')
    Say 'is-standard-user' $(if ($r -match 'admin=False') { 'PASS' } else { 'FAIL' }) 'child token is not an administrator'
    Say 'std-user-created-container-and-launched' $(if ($r -match 'launched pid') { 'PASS' } else { 'FAIL' }) 'CreateAppContainerProfile + CreateProcessW as a non-admin'
    Say 'granted-write' $(if (Test-Path "$dir\ac-out\ok.txt") { 'PASS' } else { 'FAIL' }) "ok.txt=$(Test-Path "$dir\ac-out\ok.txt")"
    Say 'ungranted-write-denied' $(if ((Test-Path "$dir\ac-out\ok.txt") -and -not (Test-Path "$dir\ac-denied\no.txt")) { 'PASS' } else { 'FAIL' }) "no.txt=$(Test-Path "$dir\ac-denied\no.txt") err=[$(((Get-Content "$dir\ac-out\e2.txt" -Raw -ErrorAction SilentlyContinue) + '').Trim())]"
  } catch { Say 'error' 'FAIL' $_.Exception.Message }
  finally { net user $u /delete 2>&1 | Out-Null; Remove-Item "C:\Users\$u" -Recurse -Force -ErrorAction SilentlyContinue }
}

'cfa' {
  try {
    $m = Get-MpComputerStatus -ErrorAction Stop
    Say 'defender-active' $(if ($m.RealTimeProtectionEnabled) { 'INFO' } else { 'INFO' }) "AMService=$($m.AMServiceEnabled) RealTime=$($m.RealTimeProtectionEnabled)"
    $old = (Get-MpPreference).EnableControlledFolderAccess
    Say 'cfa-initial' 'INFO' "EnableControlledFolderAccess=$old"
    $exe = CopyExe "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" "$root\cfa" 'mgcfa.exe'
    $docs = [Environment]::GetFolderPath('MyDocuments'); New-Item -ItemType Directory -Force $docs | Out-Null
    $target = Join-Path $docs 'mg-cfa-probe.txt'
    try {
      Set-MpPreference -EnableControlledFolderAccess Enabled -ErrorAction Stop
      Start-Sleep 5
      $now = (Get-MpPreference).EnableControlledFolderAccess
      Say 'cfa-enable' $(if ($now -eq 1) { 'PASS' } else { 'FAIL' }) "now=$now (tamper protection/policy may refuse)"
      $r = RunExe $exe "-NoProfile -Command ""try { Set-Content -Path '$target' -Value x -ErrorAction Stop; 'WROTE' } catch { 'DENIED ' + `$_.Exception.Message }"""
      $st = if (-not $m.RealTimeProtectionEnabled) { 'INFO' } elseif ($r.Out -match 'DENIED') { 'PASS' } else { 'FAIL' }
      if (-not $m.RealTimeProtectionEnabled) { Say 'cfa-note' 'INFO' 'NOT TESTABLE here: Defender real-time protection is off on the runner, CFA is inert. The result below is no evidence either way.' }
      Say 'untrusted-exe-write-to-documents' $st "$(($r.Out + $r.Err).Trim() -replace '\s+',' ')"
    } finally {
      try { Set-MpPreference -EnableControlledFolderAccess $old -ErrorAction Stop } catch { Say 'cleanup' 'FAIL' $_.Exception.Message }
      Remove-Item $target -Force -ErrorAction SilentlyContinue
    }
  } catch { Say 'not-testable' 'INFO' "Defender cmdlets unavailable or refused: $($_.Exception.Message)" }
}

'qos' {
  $name = 'mg-research-qos'
  try {
    New-NetQosPolicy -Name $name -AppPathNameMatchCondition 'mgtest.exe' -ThrottleRateActionBitsPerSecond 1000000 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
    $p = Get-NetQosPolicy -Name $name -PolicyStore ActiveStore -ErrorAction Stop
    $txt = ($p | Format-List * | Out-String).Trim() -replace '\s+',' '
    Say 'defined-and-readback' $(if ($p.AppPathNameMatchCondition -eq 'mgtest.exe' -and $txt -match '1000000') { 'PASS' } else { 'FAIL' }) $txt
    Say 'throttle-measured' 'INFO' 'NOT MEASURED: policy exists, actual throttling was not tested (loopback is not shaped; needs a real NIC test). Do not present as enforced.'
  } catch { Say 'error' 'FAIL' $_.Exception.Message }
  finally { Remove-NetQosPolicy -Name $name -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
    Say 'after-remove-exists' 'INFO' "$([bool](Get-NetQosPolicy -Name $name -PolicyStore ActiveStore -ErrorAction SilentlyContinue))" }
}

'job' {
  Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class MgJob {
  [StructLayout(LayoutKind.Sequential)] public struct BASIC { public long PerProcessUserTimeLimit; public long PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinWs; public UIntPtr MaxWs; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass; }
  [StructLayout(LayoutKind.Sequential)] public struct IOC { public ulong a,b,c,d,e,f; }
  [StructLayout(LayoutKind.Sequential)] public struct EXT { public BASIC Basic; public IOC Io; public UIntPtr ProcMem; public UIntPtr JobMem; public UIntPtr PeakProc; public UIntPtr PeakJob; }
  [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr CreateJobObject(IntPtr a, string n);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetInformationJobObject(IntPtr j, int cls, ref EXT i, int len);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);
  public static int Limit(int procId, uint n) {
    IntPtr j = CreateJobObject(IntPtr.Zero, null); EXT e = new EXT(); e.Basic.LimitFlags = 0x8; e.Basic.ActiveProcessLimit = n;
    if (!SetInformationJobObject(j, 9, ref e, Marshal.SizeOf(typeof(EXT)))) return Marshal.GetLastWin32Error();
    var p = System.Diagnostics.Process.GetProcessById(procId);
    return AssignProcessToJobObject(j, p.Handle) ? 0 : Marshal.GetLastWin32Error();
  }
}
"@
  $inner = "Start-Sleep 4; try { Start-Process ping -ArgumentList '-n','1','127.0.0.1' -Wait -NoNewWindow -ErrorAction Stop; 'CHILD_OK' } catch { 'CHILD_BLOCKED ' + `$_.Exception.Message }"
  foreach ($case in @(@{ n = 'no-limit-control'; lim = 0 }, @{ n = 'active-process-limit-1'; lim = 1 })) {
    $so = "$root\job-$($case.n).txt"
    $p = Start-Process powershell.exe -ArgumentList '-NoProfile', '-Command', $inner -PassThru -WindowStyle Hidden -RedirectStandardOutput $so
    $rc = if ($case.lim -gt 0) { [MgJob]::Limit($p.Id, [uint32]$case.lim) } else { 0 }
    $p.WaitForExit(40000) | Out-Null
    $o = (Get-Content $so -Raw -ErrorAction SilentlyContinue) + ''
    $want = if ($case.lim -gt 0) { 'CHILD_BLOCKED' } else { 'CHILD_OK' }
    Say $case.n $(if ($o -match $want) { 'PASS' } else { 'FAIL' }) "assign-rc=$rc out=$($o.Trim() -replace '\s+',' ')"
  }
  Say 'ui-limits' 'INFO' 'JOB_OBJECT_UILIMIT_* (clipboard, desktop, handles) NOT TESTED: needs an interactive desktop'
}

'firewall' {
  # built-in Windows Defender Firewall per-program rule vs. our own WFP provider
  $ps = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
  $exe = CopyExe $ps "$root\fw" 'mgfw.exe'
  $ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127|169\.254)' } | Select-Object -First 1).IPAddress
  $profiles = Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }
  Say 'profiles' 'INFO' "$($profiles -join ' ') ip=$ip"
  $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Any, 0); $l.Start(); $port = $l.LocalEndpoint.Port
  $cmd = "try { `$c = New-Object Net.Sockets.TcpClient; `$t = `$c.ConnectAsync('1.1.1.1', 443); if (`$t.Wait(6000) -and `$c.Connected) { 'CONNECTED' } else { 'FAILED timeout' } } catch { 'FAILED ' + `$_.Exception.Message }"
  $cmdLocal = "try { `$c = New-Object Net.Sockets.TcpClient; `$c.Connect('$ip', $port); 'CONNECTED' } catch { 'FAILED ' + `$_.Exception.Message }"
  $rule = 'mg-research-block'
  try {
    $b = RunExe $exe "-NoProfile -Command ""$cmd"""
    Say 'baseline-connects' $(if ($b.Out -match 'CONNECTED') { 'PASS' } else { 'FAIL' }) "$($b.Out.Trim())"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    New-NetFirewallRule -DisplayName $rule -Direction Outbound -Program $exe -Action Block -ErrorAction Stop | Out-Null
    Say 'rule-created' 'INFO' "$([int]$sw.ElapsedMilliseconds) ms to create"
    $x = RunExe $exe "-NoProfile -Command ""$cmd"""
    Say 'builtin-rule-blocks-by-path' $(if ($x.Out -match 'FAILED') { 'PASS' } else { 'FAIL' }) "$($x.Out.Trim() -replace '\s+',' ')"
    $c = RunExe $ps "-NoProfile -Command ""$cmd"""
    Say 'other-exe-unaffected' $(if ($c.Out -match 'CONNECTED') { 'PASS' } else { 'FAIL' }) "$($c.Out.Trim())"
    $own = RunExe $exe "-NoProfile -Command ""$cmdLocal"""
    Say 'blocked-exe-to-own-ip' 'INFO' "$($own.Out.Trim() -replace '\s+',' ') (local-address traffic; compare with the external result)"
    $lo = RunExe $exe "-NoProfile -Command ""try { `$c = New-Object Net.Sockets.TcpClient; `$c.Connect('127.0.0.1', $port); 'CONNECTED' } catch { 'FAILED' }"""
    Say 'loopback-same-exe' 'INFO' "$($lo.Out.Trim()) (our WFP rules blocked loopback in 3.2.x; compare)"
  } catch { Say 'error' 'FAIL' $_.Exception.Message }
  finally {
    Remove-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue
    $r = RunExe $exe "-NoProfile -Command ""$cmd"""
    Say 'after-remove-connects' $(if ($r.Out -match 'CONNECTED') { 'PASS' } else { 'FAIL' }) "$($r.Out.Trim())"
    $l.Stop()
  }
}

'etw' {
  # no-driver process-creation audit via the Kernel-Process ETW provider
  $exe = CopyExe "$env:WINDIR\System32\cmd.exe" "$root\etw" 'mgtest.exe'
  $etl = "$root\mgproc.etl"; $xmlOut = "$root\mgproc.xml"
  Remove-Item $etl, $xmlOut -Force -ErrorAction SilentlyContinue
  try {
    $s = (logman create trace mgproc -p 'Microsoft-Windows-Kernel-Process' 0x10 -o $etl -ets 2>&1 | Out-String)
    Say 'trace-start' $(if ($s -match 'successfully') { 'PASS' } else { 'FAIL' }) ($s.Trim() -replace '\s+', ' ')
    $r = RunExe $exe '/c ping -n 1 127.0.0.1'
    Start-Sleep 2
  } finally {
    logman stop mgproc -ets 2>&1 | Out-Null
  }
  tracerpt $etl -o $xmlOut -of XML -y 2>&1 | Out-Null
  $x = (Get-Content $xmlOut -Raw -ErrorAction SilentlyContinue) + ''
  $starts = [regex]::Matches($x, '<EventID[^>]*>1</EventID>').Count
  Say 'events-captured' $(if ($starts -gt 0) { 'PASS' } else { 'FAIL' }) "process-start events=$starts"
  Say 'sees-our-exe' $(if ($x -match 'mgtest\.exe') { 'PASS' } else { 'FAIL' }) 'ImageName mgtest.exe present'
  $names = [regex]::Matches($x, 'Name=.ImageName.[^>]*>([^<]+)<') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
  Say 'image-names-seen' 'INFO' ($names -join '; ')
  Say 'ping-run' 'INFO' "exit=$($r.Exit) out=$(($r.Out).Trim() -replace '\s+',' ')"
  Say 'sees-child-ping' $(if ($x -match 'PING\.EXE|ping\.exe') { 'PASS' } else { 'FAIL' }) 'child of mgtest.exe present'
  Say 'parent-pid-present' $(if ($x -match 'ParentProcessID') { 'PASS' } else { 'FAIL' }) 'ParentProcessID field'
  Say 'limits' 'INFO' 'ETW = detect after the fact. It cannot BLOCK process creation. Latency/overhead not measured.'
}

default { Say 'unknown-probe' 'FAIL' $Probe; exit 1 }
}

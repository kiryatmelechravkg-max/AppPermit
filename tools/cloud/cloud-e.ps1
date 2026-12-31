# Cloud round E: compatibility of real programs inside an AppContainer, process-start cost (container vs. plain through the same launcher path), and WFP overhead for unmatched traffic.
# Numbers are measurements on shared CI runner VMs (n stated); they are NOT performance targets and say nothing about physical machines.
param([Parameter(Mandatory)][string]$OutDir, [string]$Pub = 'C:\mg-pub', [string]$MgWfp = 'C:\mgwfp-bin\MgWfp.exe')
$root = 'C:\mg-cloud'; $wroot = 'C:\mg-test-wfp-cloud'; $acName = 'mg.cloud.e'; $taskName = 'MgCloudEStart'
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
function Pct($a, $p) { $s = @($a | Sort-Object); if ($s.Count -eq 0) { return $null }; $s[[Math]::Min($s.Count - 1, [int][Math]::Floor($p * ($s.Count - 1)))] }
try {
  if ($base.ours -ne 0) { throw 'baseline not clean' }
  Layout
  foreach ($d in "$root\req", "$root\resp", "$root\out", "$root\scripts") { New-Item -ItemType Directory -Force $d | Out-Null }
  Copy-Item "$PSScriptRoot\..\research\lt-launcher.ps1", "$PSScriptRoot\..\research\lt-start.ps1" "$root\scripts" -Force
  [void][CProf]::DeleteAppContainerProfile($acName)
  $sidp = [IntPtr]::Zero; $hr = [CProf]::CreateAppContainerProfile($acName, $acName, 'AppPermit cloud round E', [IntPtr]::Zero, 0, [ref]$sidp)
  if ($hr -ne 0) { [void][CProf]::DeriveAppContainerSidFromAppContainerName($acName, [ref]$sidp) }
  $s = ''; [void][CProf]::ConvertSidToStringSid($sidp, [ref]$s); $script:acSid = $s; $acSid = $s
  icacls $root /grant "*${acSid}:(OI)(CI)RX" | Out-Null; icacls "$root\out" /grant "*${acSid}:(OI)(CI)M" | Out-Null
  @{ Session = $exSess; Launcher = "$root\scripts\lt-launcher.ps1"; Root = $root; Result = "$root\start.result" } | ConvertTo-Json | Out-File "$root\start-args.json" -Encoding ascii
  & schtasks.exe /create /tn $taskName /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $root\scripts\lt-start.ps1 -ArgsFile $root\start-args.json" /sc once /st 00:00 /ru SYSTEM /f 2>&1 | Out-Null
  if (-not (StartLauncher)) { throw 'launcher did not start' }
  $td = "$root\bin\TokenDump.exe"; $pa = "$root\bin\ProbeApp.exe"

  # ---------------- E1 real programs found on the runner, inside the container (compat map input; no pass/fail on programs we do not control)
  $cands = @(@('git', 'git.exe', '--version'), @('node', 'node.exe', '--version'), @('python', 'python.exe', '--version'), @('java', 'java.exe', '-version'), @('7z', '7z.exe', ''), @('dotnet', 'dotnet.exe', '--version'), @('curl', 'curl.exe', '--version'), @('pwsh', 'pwsh.exe', '-NoProfile -Command "$PSVersionTable.PSVersion.ToString()"'), @('msedge', 'msedge.exe', '--version'), @('go', 'go.exe', 'version'))
  foreach ($c in $cands) {
    $cmd = Get-Command $c[1] -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { Say "E1 $($c[0])" 'NOT TESTED' 'not installed on this runner image'; continue }
    $path = $cmd.Source; $pl = (& cmd.exe /c "`"$path`" $($c[2]) 2>&1" | Out-String); $plExit = $LASTEXITCODE
    $r = AcReq "e1-$($c[0])" @($INET) "`"$path`"" $c[2] 30000 2
    Say "E1 $($c[0]) inside AppContainer (internetClient)" 'INFO' "path=$path launchOk=$($r.Ok) step=$($r.Resp.step) win32=$($r.Resp.win32) exit=$($r.Resp.exitCode) (ordinary process exit=$plExit) out=[$(Short $r.Raw 110)] | ordinary out=[$(Short $pl 110)]"
  }
  # a program with its own config in the user profile (needs files the container cannot read): git reads ~/.gitconfig
  Say 'E1 note' 'INFO' 'Programs that need the user profile, %APPDATA% or other folders not granted to the container fail or run with defaults; see round D for the access model. Electron/Chromium/GPU/COM-heavy programs are NOT TESTED.'

  # ---------------- E2 process start: container vs plain via the SAME launcher code path (opts bit 16 = plain)
  $lc = New-Object Collections.Generic.List[int]; $lp = New-Object Collections.Generic.List[int]; $bad = 0
  for ($i = 0; $i -lt 40; $i++) {
    $a = AcReq "e2ac$i" @() $td '' 20000 0; $b = AcReq "e2pl$i" @() $td '' 20000 16
    if ($a.Ok -and $a.J.isAppContainer -eq 1) { $lc.Add([int]$a.Ms) } else { $bad++ }; if ($b.Ok -and $b.J.isAppContainer -eq 0) { $lp.Add([int]$b.Ms) } else { $bad++ }
  }
  Say 'E2 launcher can start a plain (non-container) process through the same path; token confirms container=1 vs 0' $(if ($bad -eq 0) { 'PASS' } else { 'FAIL' }) "unexpectedResults=$bad of 80"
  Say 'E2 MEASUREMENT: request-to-response time, container vs plain, same launcher, TokenDump (ms), n=40 each, CI VM, includes 100 ms launcher polling' 'INFO' "container p50=$(Pct $lc 0.5) p95=$(Pct $lc 0.95) mean=$([Math]::Round(($lc | Measure-Object -Average).Average,1)) | plain p50=$(Pct $lp 0.5) p95=$(Pct $lp 0.95) mean=$([Math]::Round(($lp | Measure-Object -Average).Average,1))"

  # ---------------- E3 WFP overhead for traffic that no filter matches
  $srv = StartServer 'perf' '127.0.0.1'
  function ConnBench([int]$n) { $t = New-Object Collections.Generic.List[double]; for ($i = 0; $i -lt $n; $i++) { $sw = [Diagnostics.Stopwatch]::StartNew(); $c = New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1', $srv.port); $c.Close(); $t.Add($sw.Elapsed.TotalMilliseconds * 1000) }; return $t }
  [void](ConnBench 50)
  $none = New-Object Collections.Generic.List[double]; $withF = New-Object Collections.Generic.List[double]
  $otherPort = FreePort
  for ($round = 0; $round -lt 3; $round++) {
    foreach ($x in (ConnBench 300)) { $none.Add($x) }
    $h = Hold 'out4' '127.0.0.1' $otherPort "$wroot\blocked\ProbeApp.exe"
    if ($h.ready) { foreach ($x in (ConnBench 300)) { $withF.Add($x) } }
    [void](Release $h)
  }
  Say 'E3 MEASUREMENT: loopback TCP connect+close from an UNMATCHED process (microseconds), n=900 each, interleaved x3, CI VM' 'INFO' "no AppPermit filter p50=$([int](Pct $none 0.5)) p95=$([int](Pct $none 0.95)) | one AppPermit block filter for another exe/port installed p50=$([int](Pct $withF 0.5)) p95=$([int](Pct $withF 0.95)) (n=$($withF.Count))"
  Say 'E3 filter count scaling (100+ filters), service CPU/memory under load, file-operation overhead' 'NOT TESTED' 'only one filter at a time is supported by the research tool; file-operation overhead needs the driver that does not exist; service idle memory was recorded in round B (working set 32-50 MB for the POC)'
}
catch { Say 'EXCEPTION' 'FAIL' ($_.Exception.Message + ' @ line ' + $_.InvocationInfo.ScriptLineNumber) }
finally {
  Finish $base {
    New-Item "$root\stop" -ItemType File -Force | Out-Null; Start-Sleep -Milliseconds 800
    if ($script:launcherPid -gt 0) { Stop-Process -Id $script:launcherPid -Force -ErrorAction SilentlyContinue }
    Copy-Item "$root\out\*.txt" "$OutDir\raw\" -ErrorAction SilentlyContinue
    & schtasks.exe /delete /tn $taskName /f 2>&1 | Out-Null; [void][CProf]::DeleteAppContainerProfile($acName)
    $mapKey = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\$($script:acSid)"
    Say 'S7 scheduled task and AppContainer profile removed' $(if (-not (& schtasks.exe /query /tn $taskName 2>$null) -and $script:acSid -and -not (Test-Path $mapKey)) { 'PASS' } else { 'FAIL' }) "mappingPresent=$(Test-Path $mapKey)"
  }
}

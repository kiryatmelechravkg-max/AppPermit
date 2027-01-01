# PoC-5: WFP app-path block rule and the exposure window. Research only; dynamic WFP session (rule dies with its holder process). Everything removed in Finish.
param([Parameter(Mandatory)][string]$OutDir, [string]$Pub = 'C:\mg-pub', [string]$MgWfp = 'C:\mgwfp-bin\MgWfp.exe')
$root = 'C:\mg-poc5'; $wroot = 'C:\mg-poc5-wfp'
. "$PSScriptRoot\..\cloud\common.ps1"
function Say($c, $s, $d) { $l = "poc | $c | $s | $d"; Write-Host $l; Add-Content $script:Report $l -Encoding utf8 }
$blocked = "$wroot\blocked\ProbeApp.exe"; $allowed = "$wroot\allowed\ProbeApp.exe"
function Launch($exe, $port) {
  $of = "$root\l-$([guid]::NewGuid().ToString('N')).out"
  $p = Start-Process $exe -ArgumentList "net connect --host 127.0.0.1 --port $port --timeout-ms 2500" -PassThru -WindowStyle Hidden -RedirectStandardOutput $of -RedirectStandardError "$of.err"; $null = $p.Handle
  return @{ p = $p; of = $of }
}
function Res($l) { $l.p.WaitForExit(25000) | Out-Null; $t = Get-Content $l.of -Raw -ErrorAction SilentlyContinue; $j = Parse $t; Remove-Item $l.of, "$($l.of).err" -ErrorAction SilentlyContinue; return $j }
function Pct($v) { if ($v.Count -eq 0) { return 'n=0' }; $s = @($v | Sort-Object); "n=$($s.Count) min=$([math]::Round($s[0])) p50=$([math]::Round($s[[int][math]::Floor(($s.Count - 1) * 0.5)])) p95=$([math]::Round($s[[int][math]::Floor(($s.Count - 1) * 0.95)])) max=$([math]::Round($s[-1])) ms" }
$base = Snapshot; EnvLine $base
try {
  if ($base.ours -ne 0) { throw 'baseline not clean' }
  Layout
  $s1 = StartServer 'e1' '127.0.0.1'; $s2 = StartServer 'e1b' '127.0.0.1'
  Say 'servers' 'INFO' "e1=$($s1.port) e1b=$($s2.port)"

  # ---------- E0 baseline: no rule, both copies connect
  $a = Res (Launch $blocked $s1.port); $b = Res (Launch $allowed $s1.port)
  Say 'E0 baseline without rule: both copies connect' $(if ($a.success -and $b.success) { 'PASS' } else { 'FAIL' }) "blocked-copy=$($a.success) allowed-copy=$($b.success)"

  # ---------- E1 rule exists BEFORE the process is launched
  $hd = Hold 'out4' '127.0.0.1' $s1.port $blocked
  if (-not $hd.ready) { Say 'E1' 'FAIL' 'could not install rule'; throw 'hold failed' }
  $before = Accepts $s1; $ok = 0; $fail = 0; $null_ = 0; $lat = @()
  for ($i = 0; $i -lt 120; $i++) { $sw = [Diagnostics.Stopwatch]::StartNew(); $r = Res (Launch $blocked $s1.port); $lat += $sw.ElapsedMilliseconds; if ($null -eq $r) { $null_++ } elseif ($r.success) { $ok++ } else { $fail++ } }
  $leak = (Accepts $s1) - $before
  Say 'E1a rule installed before launch: 120 sequential launches of the blocked path, each connecting as its first action' $(if ($ok -eq 0 -and $leak -eq 0 -and $fail -eq 120) { 'PASS' } else { 'FAIL' }) "connected=$ok blocked=$fail noOutput=$null_ serverAcceptedFromThem=$leak launchToExit $(Pct $lat)"
  # parallel mixed batches: blocked and allowed launched at the same moment
  $bl = @{ ok = 0; fail = 0; none = 0 }; $al = @{ ok = 0; fail = 0; none = 0 }; $before = Accepts $s1; $total = 0
  for ($batch = 0; $batch -lt 5; $batch++) {
    $ls = @(); for ($i = 0; $i -lt 10; $i++) { $ls += , @('b', (Launch $blocked $s1.port)); $ls += , @('a', (Launch $allowed $s1.port)) }
    foreach ($e in $ls) { $r = Res $e[1]; $t = if ($e[0] -eq 'b') { $bl } else { $al }; if ($null -eq $r) { $t.none++ } elseif ($r.success) { $t.ok++ } else { $t.fail++ } ; $total++ }
  }
  $delta = (Accepts $s1) - $before
  Say 'E1b parallel: 50 blocked + 50 allowed launched in 5 waves of 20 simultaneous processes' $(if ($bl.ok -eq 0 -and $bl.fail -eq 50 -and $al.ok -eq 50 -and $delta -eq 50) { 'PASS' } else { 'FAIL' }) "blocked: connected=$($bl.ok) blocked=$($bl.fail) none=$($bl.none); allowed: connected=$($al.ok) failed=$($al.fail) none=$($al.none); serverAccepted=$delta (expected exactly the 50 allowed)"
  $o = Res (Launch $blocked $s2.port); Say 'E1c negative: blocked exe to a different port is not affected' $(if ($o.success) { 'PASS' } else { 'FAIL' }) "success=$($o.success)"

  # ---------- E4 identity: what does a path rule actually match?
  New-Item -ItemType Directory -Force "$wroot\other" | Out-Null; Copy-Item $blocked "$wroot\other\ProbeApp.exe"
  Copy-Item $blocked "$wroot\blocked\renamed.exe"
  & cmd.exe /c "mklink /H `"$wroot\blocked\hardlink.exe`" `"$blocked`"" 2>&1 | Out-Null
  & cmd.exe /c "mklink /J `"$wroot\jn`" `"$wroot\blocked`"" 2>&1 | Out-Null
  foreach ($c in @(@('identical copy in another directory', "$wroot\other\ProbeApp.exe"), @('renamed copy in the same directory', "$wroot\blocked\renamed.exe"), @('hard link to the blocked file', "$wroot\blocked\hardlink.exe"), @('same file through a directory junction', "$wroot\jn\ProbeApp.exe"), @('same file, different path case', ($blocked.ToUpper())))) {
    $exe = $c[1]; if (-not (Test-Path $exe)) { Say "E4 $($c[0])" 'NOT TESTED' "missing $exe"; continue }
    $r = Res (Launch $exe $s1.port); Say "E4 $($c[0]) vs rule on '$blocked'" 'INFO' "connected=$($r.success) (true = NOT covered by the path rule)"
  }
  Say 'E1 rule removed' $(if (Release $hd) { 'PASS' } else { 'FAIL' }) (GetState).text

  # ---------- E3 failure modes
  $hd = Hold 'out4' '127.0.0.1' $s1.port $blocked
  $r = Res (Launch $blocked $s1.port); Say 'E3a before holder death: blocked' $(if (-not $r.success) { 'PASS' } else { 'FAIL' }) "success=$($r.success)"
  try { $hd.p.Kill() } catch {}; $hd.p.WaitForExit(10000) | Out-Null; Start-Sleep -Milliseconds 800
  $st = GetState; $r = Res (Launch $blocked $s1.port)
  Say 'E3b holder process killed (crash): rule disappears immediately -> fail-OPEN' $(if ($st.ours -eq 0 -and $r.success) { 'PASS' } else { 'FAIL' }) "filters_ours=$($st.ours) blockedCopyConnects=$($r.success) (PASS = behaviour confirmed, i.e. a crash of the rule owner removes protection)"
  $hd = Hold 'bogus' '127.0.0.1' $s1.port $blocked
  $r = Res (Launch $blocked $s1.port); Say 'E3c installation failure (invalid layer) is detectable and leaves no protection' $(if (-not $hd.ready -and $r.success) { 'PASS' } else { 'FAIL' }) "holderReady=$($hd.ready) blockedCopyConnects=$($r.success)"
  try { $hd.p.Kill() } catch {}
  $hd = Hold 'out4' '127.0.0.1' $s1.port "$wroot\does-not-exist.exe"
  Say 'E3d rule for a path that does not exist' 'INFO' "holderReady=$($hd.ready) (observed whether WFP accepts a not-yet-existing app path)"
  [void](Release $hd)

  # ---------- E2 reactive: rule NOT present; the policy engine must detect the new process and install the rule afterwards
  $trials = 12; $leaked = 0; $rt = @(); $detail = @()
  for ($i = 0; $i -lt $trials; $i++) {
    $b0 = Accepts $s1; $sw = [Diagnostics.Stopwatch]::StartNew()
    $l = Launch $blocked $s1.port                                  # the "unknown" process starts
    $out = "$root\r-$i.out"                                         # detection is instantaneous here (we are the launcher): best case for the reactive design
    $hp = Start-Process $MgWfp -ArgumentList 'hold-spec', "`"$blocked`"", 'out4', '127.0.0.1', "$($s1.port)" -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError "$out.err"
    $ready = $false; for ($k = 0; $k -lt 600; $k++) { Start-Sleep -Milliseconds 5; if ((Test-Path $out) -and ((Get-Content $out -Raw -ErrorAction SilentlyContinue) -match 'READY')) { $ready = $true; break } }
    $msReady = $sw.ElapsedMilliseconds; $rt += $msReady
    $r = Res $l; $d = (Accepts $s1) - $b0; if ($d -ge 1) { $leaked++ }
    $detail += "t$i ready=$ready ${msReady}ms serverSaw=$d"
    try { $hp.Kill() } catch {}; $hp.WaitForExit(10000) | Out-Null; for ($k = 0; $k -lt 40 -and (GetState).ours -ne 0; $k++) { Start-Sleep -Milliseconds 250 }
  }
  $detail | Out-File "$OutDir\raw\e2-trials.txt" -Encoding utf8
  Say 'E2 reactive install (launch first, then install the rule with zero detection delay): process reached the server before the rule existed' $(if ($leaked -gt 0) { 'PASS' } else { 'INFO' }) "leaked=$leaked of $trials; launch->rule-ready $(Pct $rt). PASS means 'a window was measured'; INFO/0 would mean this tooling did not lose the race, which does not prove absence of a window"
  Say 'E2b conclusion scope' 'INFO' 'measured only for ProbeApp (.NET, ~70-100 ms to first connect) and a user-mode installer (new process + WFP transaction). No kernel process-creation callback or driver was used (not allowed in this task).'
} catch { Say 'poc5 fatal' 'FAIL' $_.Exception.Message }
finally { Finish $base $null }

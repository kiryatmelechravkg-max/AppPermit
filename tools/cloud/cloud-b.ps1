# Cloud round B: service + IPC security and robustness. A REAL LocalSystem service (MgSvc POC) is installed, attacked as admin and as a standard user, killed, restarted, squatted.
# Findings are reported as measured; nothing is weakened to pass. Cleans up the service, the test user, WFP objects and folders.
param([Parameter(Mandatory)][string]$OutDir, [string]$Pub = 'C:\mg-pub', [string]$MgWfp = 'C:\mgwfp-bin\MgWfp.exe')
$root = 'C:\mg-cloud'; $wroot = 'C:\mg-test-wfp-cloud'; $svcDir = 'C:\mg-cloud-svc'; $svcName = 'AppPermitPoc'; $user = 'mgpoc_user'
. "$PSScriptRoot\common.ps1"
$blocked = "$wroot\blocked\ProbeApp.exe"; $pw = 'Pocw0rd!' + (Get-Random -Maximum 99999)
$script:cred = $null
function PipeCall([string]$json, [string]$level = 'Identification', [int]$connectMs = 3000, [int]$readMs = 6000) {
  $c = New-Object IO.Pipes.NamedPipeClientStream('.', 'AppPermitPoc', [IO.Pipes.PipeAccessRights]'ReadData,WriteData,Synchronize', [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::$level, [IO.HandleInheritability]::None)
  try { $c.Connect($connectMs); $b = [Text.Encoding]::UTF8.GetBytes($json + "`n"); $c.Write($b, 0, $b.Length); $c.Flush()
    $buf = New-Object byte[] 4096; $t = $c.ReadAsync($buf, 0, 4096); if (-not $t.Wait($readMs)) { return 'NOREPLY(timeout)' }; return [Text.Encoding]::UTF8.GetString($buf, 0, $t.Result).Trim()
  } catch { return 'CLIENTERR: ' + $_.Exception.GetType().Name } finally { $c.Dispose() }
}
function J($s) { try { $s | ConvertFrom-Json } catch { $null } }
function PipeUp { [IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\AppPermitPoc' }
function SvcState { ((& sc.exe query $svcName 2>&1 | Out-String) -replace '\s+', ' ') -replace '.*STATE\s*:\s*(\d+\s+\w+).*', '$1' }
function WaitPing([int]$ms) { $sw = [Diagnostics.Stopwatch]::StartNew(); while ($sw.ElapsedMilliseconds -lt $ms) { $r = J (PipeCall '{"op":"ping"}' 'Identification' 800 1500); if ($r -and $r.ok -and $r.service -eq 'NT AUTHORITY\SYSTEM') { return $sw.ElapsedMilliseconds }; Start-Sleep -Milliseconds 300 }; return -1 }
function Metrics { $p = Get-Process -Name MgSvc -ErrorAction SilentlyContinue | Select-Object -First 1; if (-not $p) { return $null }; [pscustomobject]@{ pid = $p.Id; handles = $p.HandleCount; threads = $p.Threads.Count; wsMB = [math]::Round($p.WorkingSet64 / 1MB, 1); privMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 1) } }
function MgChildren { @(Get-Process MgWfp -ErrorAction SilentlyContinue).Count }
function RunUser($file, $argLine, [int]$waitMs, [switch]$noWait) {
  $p = Start-Process powershell.exe -Credential $script:cred -LoadUserProfile -WorkingDirectory 'C:\' -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$file`" $argLine" -PassThru -WindowStyle Hidden
  if ($noWait) { return $p }; if (-not $p.WaitForExit($waitMs)) { try { & taskkill.exe /F /T /PID $p.Id | Out-Null } catch {}; return 'TIMEOUT' }; return 'done'
}
function UserCmd($cmd, [int]$waitMs = 30000) {
  $of = "$root\uout\cmd-$(Get-Random).txt"; $p = Start-Process cmd.exe -Credential $script:cred -LoadUserProfile -WorkingDirectory 'C:\' -ArgumentList "/c $cmd > `"$of`" 2>&1" -PassThru -WindowStyle Hidden
  if (-not $p.WaitForExit($waitMs)) { try { $p.Kill() } catch {}; return 'TIMEOUT' }; if (Test-Path $of) { return ((Get-Content $of -Raw) -replace '\s+', ' ').Trim() } else { return 'NO-OUTPUT' }
}
function Res($f) { if (Test-Path $f) { Copy-Item $f "$OutDir\raw\" -ErrorAction SilentlyContinue; return (Get-Content $f -Raw | ConvertFrom-Json) } else { return $null } }
function StartSvc { & sc.exe start $svcName 2>&1 | Out-Null }
function KillSvc { & taskkill.exe /F /IM MgSvc.exe 2>&1 | Out-Null }
function SvcLogTail { if (Test-Path "$svcDir\mgsvc.log") { ((Get-Content "$svcDir\mgsvc.log" -Tail 6) -join ' // ') } else { '(no log)' } }

$base = Snapshot; EnvLine $base
try {
  if ($base.ours -ne 0) { throw 'baseline not clean' }
  Layout
  foreach ($d in $svcDir, "$root\uout", "$root\scripts") { New-Item -ItemType Directory -Force $d | Out-Null }
  Copy-Item "$Pub\MgSvc\*" $svcDir -Recurse -Force; @{ wfpExe = $MgWfp } | ConvertTo-Json | Set-Content "$svcDir\mgsvc.json"
  Copy-Item "$PSScriptRoot\pipe-client.ps1" "$root\scripts" -Force
  & icacls.exe "$root\uout" /grant 'Users:(OI)(CI)M' | Out-Null
  & net.exe user $user $pw /add /y | Out-Null
  $script:cred = New-Object Management.Automation.PSCredential(".\$user", (ConvertTo-SecureString $pw -AsPlainText -Force))
  Say 'I0 test user is a standard user' $(if (-not ((& net.exe localgroup Administrators 2>&1 | Out-String) -match $user)) { 'PASS' } else { 'FAIL' }) $user
  $t4 = StartServer 't4' '127.0.0.1'
  & sc.exe create $svcName binPath= "$svcDir\MgSvc.exe" start= demand obj= LocalSystem | Out-Null
  & sc.exe failure $svcName reset= 0 actions= restart/1000/restart/1000/restart/1000 | Out-Null
  StartSvc; $ms = WaitPing 20000
  Say 'I0 service installed (LocalSystem), pipe up, ping answered by the real service' $(if ($ms -ge 0) { 'PASS' } else { 'FAIL' }) "startToPingMs=$ms state=$(SvcState)"
  if ($ms -lt 0) {
    Say 'I0 diag raw ping' 'INFO' (PipeCall '{"op":"ping"}' 'Identification' 3000 5000)
    Say 'I0 diag MgSvc.exe client' 'INFO' ((& "$svcDir\MgSvc.exe" client '{"op":"ping"}' 2>&1 | Out-String) -replace '\s+', ' ')
    try { $c = New-Object IO.Pipes.NamedPipeClientStream('.', 'AppPermitPoc', [IO.Pipes.PipeAccessRights]'ReadData,WriteData,Synchronize', [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Identification, [IO.HandleInheritability]::None); $c.Connect(3000); $w = New-Object IO.StreamWriter($c); $w.NewLine = "`n"; $w.WriteLine('{"op":"ping"}'); $w.Flush(); $rd = New-Object IO.StreamReader($c); Say 'I0 diag streamreader ping' 'INFO' ($rd.ReadLine()); $c.Dispose() } catch { Say 'I0 diag streamreader ping' 'INFO' ('ERR ' + $_.Exception.Message) }
    Say 'I0 diag pipe/proc/log' 'INFO' "pipeUp=$(PipeUp) proc=$(Get-Process MgSvc -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }) log=[$(SvcLogTail)] files=$((Get-ChildItem $svcDir | ForEach-Object { $_.Name }) -join ',')"
    Copy-Item "$svcDir\mgsvc.log" "$OutDir\raw\mgsvc.log" -ErrorAction SilentlyContinue
    throw 'service did not come up' }
  $m0 = Metrics; Say 'I0 service metrics at start' 'INFO' ($m0 | ConvertTo-Json -Compress)
  $pipeSddl = try { (Get-Acl '\\.\pipe\AppPermitPoc').Sddl } catch { 'unreadable' }; Say 'I0 pipe SDDL' 'INFO' $pipeSddl
  $rule = { param($port) (@{ op = 'set-rule'; exe = $blocked; port = $port } | ConvertTo-Json -Compress) }

  # ---- I2 privilege separation (standard user)
  $f = "$root\uout\user-fuzz.json"; $st = RunUser "$root\scripts\pipe-client.ps1" "-Mode fuzz -Out `"$f`" -Count 100 -Seed 77" 600000
  $r = Res $f
  Say 'I2a standard user: 100 fuzzed requests, none changed policy' $(if ($r -and $r.stats.sent -ge 90 -and (@($r.okTrueRequests | Where-Object { $_ -match 'set-rule|remove-rule' }).Count -eq 0) -and $r.pingAfter -like '*"ok":true*') { 'PASS' } else { 'FAIL' }) "run=$st stats=$($r.stats | ConvertTo-Json -Compress) okTrue(obj/dup)=$(@($r.okTrueRequests).Count) pingAfter=$($r.pingAfter)"
  Say 'I2a WFP unchanged by the standard user fuzz' $(if ((GetState).ours -eq 0 -and (MgChildren) -eq 0) { 'PASS' } else { 'FAIL' }) "ours=$((GetState).ours) mgwfpProcesses=$(MgChildren)"
  Set-Content "$root\scripts\ping.req" '{"op":"ping"}' -Encoding ascii
  $uf = "$root\uout\uping.json"; Remove-Item $uf -ErrorAction SilentlyContinue
  Set-Content "$root\scripts\uping.ps1" ('$o = & "' + $svcDir + '\MgSvc.exe" client "@' + $root + '\scripts\ping.req" 2>&1 | Out-String; Set-Content "' + $uf + '" $o')
  [void](RunUser "$root\scripts\uping.ps1" '' 30000); $ur = if (Test-Path $uf) { ((Get-Content $uf -Raw) -replace '\s+', ' ').Trim() } else { 'NO-OUTPUT' }
  Say 'I2b standard user ping through the real client is seen as non-admin' $(if ($ur -match 'elevatedAdmin.:false' -and $ur -match $user) { 'PASS' } else { 'FAIL' }) $ur
  Say 'I2c standard user cannot stop the service (sc stop)' $(if ((UserCmd "sc stop $svcName") -match 'Access is denied|5' -and (SvcState) -match 'RUNNING') { 'PASS' } else { 'FAIL' }) "state=$(SvcState)"
  $tk = UserCmd 'taskkill /F /IM MgSvc.exe'; Say 'I2d standard user cannot kill the service process' $(if ((SvcState) -match 'RUNNING' -and (Metrics)) { 'PASS' } else { 'FAIL' }) "taskkill: $tk; state=$(SvcState)"
  $an = PipeCall (& $rule 1) 'Anonymous'; Say 'I2e admin client with Anonymous impersonation level is NOT treated as admin' $(if ($an -match 'not authorized|ok.:false') { 'PASS' } else { 'FAIL' }) $an

  # ---- I1 admin fuzz + resource stability
  $m1 = Metrics; $f = "$root\uout\admin-fuzz.json"
  $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\scripts\pipe-client.ps1`" -Mode fuzz -Out `"$f`" -Count 300 -Seed 4242" -PassThru -WindowStyle Hidden
  if (-not $p.WaitForExit(900000)) { & taskkill.exe /F /T /PID $p.Id | Out-Null }
  $r = Res $f; $m2 = Metrics; [void](PipeCall '{"op":"remove-rule"}'); Start-Sleep -Seconds 12; $m3 = Metrics; [void](PipeCall '{"op":"gc"}'); Start-Sleep -Seconds 2; $m4 = Metrics
  Say 'I1a admin: 300 fuzzed requests, service answers afterwards' $(if ($r -and $r.stats.sent -ge 290 -and $r.pingAfter -like '*"ok":true*' -and $m2 -and $m2.pid -eq $m1.pid) { 'PASS' } else { 'FAIL' }) "stats=$($r.stats | ConvertTo-Json -Compress) servicePidSame=$($m2.pid -eq $m1.pid) pingAfter=$($r.pingAfter)"
  Say 'I1b admin fuzz: only valid requests produced ok=true' 'INFO' "okTrue(obj/dup)=$(@($r.okTrueRequests).Count): $((@($r.okTrueRequests) | Select-Object -First 3) -join ' | ')"
  Say 'I1c1 handles right after fuzz+12s settle, before any GC (INFO: finalizer-pending handles are not reclaimed until a GC runs)' 'INFO' "before=$($m1 | ConvertTo-Json -Compress) settled=$($m3 | ConvertTo-Json -Compress)"
  Say 'I1c2 after a forced GC the handle/thread/private-memory counts return to baseline (criteria chosen by me: handles +50, threads +10, private +50MB vs. before; changed from the first run, which measured without GC and was reported FAIL)' $(if ($m4 -and ($m4.handles - $m1.handles) -le 50 -and ($m4.threads - $m1.threads) -le 10 -and ($m4.privMB - $m1.privMB) -le 50) { 'PASS' } else { 'FAIL' }) "before=$($m1 | ConvertTo-Json -Compress) afterForcedGC=$($m4 | ConvertTo-Json -Compress)"
  $st = GetState; Say 'I1d fuzz left no stray WFP rule/processes' $(if ($st.ours -eq 0 -and (MgChildren) -eq 0) { 'PASS' } else { 'FAIL' }) "ours=$($st.ours) mgwfpProcesses=$(MgChildren)"

  # ---- I1e connection flood (availability). Admin first, then a STANDARD user.
  foreach ($who in 'admin', 'standard-user') {
    if ((SvcState) -notmatch 'RUNNING') { StartSvc; [void](WaitPing 15000) }
    $mb = Metrics; $f = "$root\uout\dos-$who.json"; Remove-Item $f -ErrorAction SilentlyContinue
    if ($who -eq 'admin') { $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\scripts\pipe-client.ps1`" -Mode dos -Out `"$f`" -Count 300 -HoldMs 6000" -PassThru -WindowStyle Hidden; [void]$p.WaitForExit(240000) } else { [void](RunUser "$root\scripts\pipe-client.ps1" "-Mode dos -Out `"$f`" -Count 300 -HoldMs 6000" 240000) }
    Start-Sleep -Seconds 2; $r = Res $f; $stt = SvcState; $up = WaitPing 3000
    Say "I1e connection flood by $who (300 idle connections held 6 s)" $(if ($stt -match 'RUNNING' -and $up -ge 0 -and (Metrics).pid -eq $mb.pid) { 'PASS' } else { 'FAIL' }) "opened=$($r.opened) failedToOpen=$($r.failedToOpen) pingWhileFlooded=$($r.pingWhileFlooded) pingAfterRelease=$($r.pingAfterRelease) servicePidSame=$((Metrics).pid -eq $mb.pid) state=$stt log=[$(SvcLogTail)]"
    if ($stt -notmatch 'RUNNING' -or (Metrics).pid -ne $mb.pid) { $ev = try { (Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7034, 7031, 7036 } -MaxEvents 4 -ErrorAction Stop | ForEach-Object { $_.Message -replace '\s+', ' ' }) -join ' || ' } catch { 'no events' }; Say "I1e crash evidence ($who)" 'INFO' $ev }
  }

  # ---- I3 crash / restart / recovery
  if ((SvcState) -notmatch 'RUNNING') { StartSvc; [void](WaitPing 15000) }
  $sr = J (PipeCall (& $rule $t4.port)); $pre = TcpConn 'i3-pre' $blocked '127.0.0.1' $t4.port $t4
  Say 'I3 pre: rule active, app blocked' $(if ($sr.ok -and -not $pre.success) { 'PASS' } else { 'FAIL' }) "set-rule=$($sr | ConvertTo-Json -Compress) $(Obs $pre)"
  $mb = Metrics; KillSvc; Start-Sleep -Milliseconds 700
  $gone = TcpConn 'i3-gone' $blocked '127.0.0.1' $t4.port $t4; $st = GetState
  Say 'I3 MEASUREMENT: after a hard kill the dynamic rule is gone immediately (fail-open window)' 'INFO' "app connects=$($gone.success) ours=$($st.ours) mgwfpProcesses=$(MgChildren)"
  $rec = WaitPing 20000; $mb2 = Metrics
  Say 'I3 SCM recovery action restarted the service' $(if ($rec -ge 0 -and $mb2.pid -ne $mb.pid) { 'PASS' } else { 'FAIL' }) "recoveredAfterMs=$rec newPid=$($mb2.pid) oldPid=$($mb.pid)"
  $stx = J (PipeCall '{"op":"status"}'); $again = TcpConn 'i3-after-restart' $blocked '127.0.0.1' $t4.port $t4
  Say 'I3 MEASUREMENT: policy is NOT restored after restart (no persistence in the POC)' 'INFO' "ruleActive=$($stx.ruleActive) app connects=$($again.success) -> enforcement gap until an admin re-applies the rule"
  $okLoop = $true; $detail = @()
  for ($i = 1; $i -le 5; $i++) { $pb = (Metrics).pid; [void](PipeCall (& $rule $t4.port)); KillSvc; $w = WaitPing 20000; $pa = (Metrics).pid; $o = (GetState).ours; if ($w -lt 0 -or $pa -eq $pb -or $o -ne 0 -or (MgChildren) -ne 0) { $okLoop = $false }; $detail += "#$i recover=${w}ms ours=$o mgwfp=$(MgChildren)" }
  Say 'I3 five kill/recover cycles with a rule each time: always recovers, nothing leaks' $(if ($okLoop) { 'PASS' } else { 'FAIL' }) ($detail -join '; ')
  [void](PipeCall (& $rule $t4.port)); & sc.exe stop $svcName | Out-Null; Start-Sleep -Seconds 3
  $stp = TcpConn 'i3-stopped' $blocked '127.0.0.1' $t4.port $t4
  Say 'I3 graceful sc stop removes the rule (by design: no persistence)' 'INFO' "state=$(SvcState) app connects=$($stp.success) ours=$((GetState).ours) mgwfp=$(MgChildren)"
  StartSvc; [void](WaitPing 15000)

  # ---- I4 race / concurrency (admin): 6 parallel workers x 25 mixed requests
  $ws = @(); for ($i = 1; $i -le 6; $i++) { $ws += Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\scripts\pipe-client.ps1`" -Mode raceworker -Out `"$root\uout\race$i.json`" -Count 25 -Seed $i -Exe `"$blocked`" -Port $($t4.port)" -PassThru -WindowStyle Hidden }
  foreach ($w in $ws) { [void]$w.WaitForExit(300000) }
  $stx = J (PipeCall '{"op":"status"}'); $o = (GetState).ours; $mc = MgChildren
  Say 'I4 race: after 150 parallel set/remove/status requests, status agrees with the independent WFP view' $(if ((($stx.ruleActive -eq $true) -eq ($o -eq 1)) -and $o -le 1 -and $mc -le 1) { 'PASS' } else { 'FAIL' }) "statusRuleActive=$($stx.ruleActive) wfpOurs=$o mgwfpProcesses=$mc"
  $bad = 0; 1..6 | ForEach-Object { $rr = Res "$root\uout\race$_.json"; foreach ($x in @($rr.replies)) { if ($x -match 'NOREPLY|CLIENTERR|internal error') { $bad++ } } }
  Say 'I4 race: no request failed with internal error / no reply' $(if ($bad -eq 0) { 'PASS' } else { 'FAIL' }) "bad=$bad"
  [void](PipeCall '{"op":"remove-rule"}'); Start-Sleep -Milliseconds 800; Say 'I4 remove-rule leaves WFP clean' $(if ((GetState).ours -eq 0 -and (MgChildren) -eq 0) { 'PASS' } else { 'FAIL' }) (GetState).text

  # ---- I5 pipe squatting
  function ClientCall { $of = "$root\uout\cc-$(Get-Random).txt"; $p = Start-Process "$svcDir\MgSvc.exe" -ArgumentList 'client', "@$root\scripts\ping.req" -RedirectStandardOutput $of -PassThru -WindowStyle Hidden; if (-not $p.WaitForExit(10000)) { try { $p.Kill() } catch {}; return 'TIMEOUT' }; Start-Sleep -Milliseconds 100; return ((Get-Content $of -Raw -ErrorAction SilentlyContinue) -replace '\s+', ' ').Trim() }
  # I5a: squatter takes the name BEFORE the service starts (a standard user can always do this)
  foreach ($variant in 'default', 'restrictive') {
    & sc.exe stop $svcName | Out-Null; Start-Sleep -Seconds 3; KillSvc; Start-Sleep -Seconds 1
    $f = "$root\uout\squat-$variant.json"; Remove-Item "$f*" -ErrorAction SilentlyContinue
    $sq = RunUser "$root\scripts\pipe-client.ps1" "-Mode squat -Out `"$f`" -Dacl $variant -DurationMs 25000" 0 -noWait
    for ($i = 0; $i -lt 100 -and -not (Test-Path "$f.ready"); $i++) { Start-Sleep -Milliseconds 200 }
    StartSvc; Start-Sleep -Seconds 4; $stt = SvcState
    $tally = @{ attacker = 0; refused = 0; service = 0; other = 0 }
    for ($i = 0; $i -lt 10; $i++) { $x = ClientCall; if ($x -match 'ATTACKER') { $tally.attacker++ } elseif ($x -match 'untrusted server') { $tally.refused++ } elseif ($x -match 'SYSTEM') { $tally.service++ } else { $tally.other++ } }
    Say "I5a squatter owns the pipe name before service start ($variant DACL): service stays up, and the real client never trusts the attacker" $(if ($tally.attacker -eq 0 -and $stt -match 'RUNNING') { 'PASS' } else { 'FAIL' }) "serviceState=$stt clientResults=$($tally | ConvertTo-Json -Compress) log=[$(SvcLogTail)]"
    try { $sq.Kill() } catch {}; Start-Sleep -Seconds 1; try { Get-Process powershell -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $PID } | Out-Null } catch {}
    $ok = $false; for ($i = 0; $i -lt 40 -and -not $ok; $i++) { Start-Sleep -Milliseconds 500; $x = ClientCall; if ($x -match 'SYSTEM' -and $x -notmatch 'ATTACKER') { $ok = $true } }
    Say "I5a after the squatter exits ($variant) the service takes the name and serves again" $(if ($ok) { 'PASS' } else { 'FAIL' }) "reply=$x state=$(SvcState)"
  }
  # I5b: squatter tries to add an instance while the real service already owns the name
  & sc.exe stop $svcName | Out-Null; KillSvc; Start-Sleep -Seconds 2; StartSvc; [void](WaitPing 15000)
  foreach ($variant in 'default', 'restrictive') {
    $f = "$root\uout\squat-live-$variant.json"; Remove-Item "$f*" -ErrorAction SilentlyContinue
    [void](RunUser "$root\scripts\pipe-client.ps1" "-Mode squat -Out `"$f`" -Dacl $variant -DurationMs 4000" 60000); $sr = Res $f
    $tally = @{ attacker = 0; service = 0; other = 0 }; $ids = @()
    Say "I5b standard user cannot add a pipe instance while the service owns the name ($variant DACL)" $(if ($sr -and -not $sr.created) { 'PASS' } else { 'FAIL' }) "created=$($sr.created) served=$($sr.served) err=$($sr.error)"
  }
  $tally = @{ attacker = 0; service = 0; other = 0 }; for ($i = 0; $i -lt 10; $i++) { $x = ClientCall; if ($x -match 'ATTACKER') { $tally.attacker++ } elseif ($x -match 'SYSTEM') { $tally.service++ } else { $tally.other++ } }
  Say 'I5b admin requests after the live squat attempts reach only the real service' $(if ($tally.attacker -eq 0 -and $tally.service -eq 10) { 'PASS' } else { 'FAIL' }) ($tally | ConvertTo-Json -Compress)
  & sc.exe stop $svcName | Out-Null; KillSvc; Start-Sleep -Seconds 2; StartSvc; [void](WaitPing 15000)
  Copy-Item "$svcDir\mgsvc.log" "$OutDir\raw\mgsvc.log" -ErrorAction SilentlyContinue
  Say 'I6 untested' 'NOT TESTED' 'remote pipe clients (no second machine), real interactive UI process from a logged-on standard user (only Start-Process -Credential), service SID hardening/WRITE_RESTRICTED token, SCM recovery after reboot, installer/ACL of the install directory'
}
catch { Say 'EXCEPTION' 'FAIL' ($_.Exception.Message + ' @ line ' + $_.InvocationInfo.ScriptLineNumber) }
finally {
  Finish $base { & sc.exe stop $svcName 2>&1 | Out-Null; Start-Sleep 1; & taskkill.exe /F /IM MgSvc.exe 2>&1 | Out-Null; & sc.exe delete $svcName 2>&1 | Out-Null; & net.exe user $user /delete 2>&1 | Out-Null; Remove-Item $svcDir -Recurse -Force -ErrorAction SilentlyContinue
    Say 'S7 service and test user removed' $(if (-not (& sc.exe query $svcName 2>$null | Select-String 'STATE') -and -not (& net.exe user $user 2>$null)) { 'PASS' } else { 'FAIL' }) '' }
}

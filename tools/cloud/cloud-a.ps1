# Cloud round A: network enforcement matrix (TCP/UDP, outbound/inbound, IPv4/IPv6 loopback), path/identity behaviour of a path-based rule, child-process/interpreter bypass.
# Non-AppContainer processes (AppContainer+WFP was measured in launcher-tcp). Test only: dynamic WFP session, one filter at a time, everything removed in Finish.
param([Parameter(Mandatory)][string]$OutDir, [string]$Pub = 'C:\mg-pub', [string]$MgWfp = 'C:\mgwfp-bin\MgWfp.exe')
$root = 'C:\mg-cloud'; $wroot = 'C:\mg-test-wfp-cloud'
. "$PSScriptRoot\common.ps1"
$blocked = "$wroot\blocked\ProbeApp.exe"; $allowed = "$wroot\allowed\ProbeApp.exe"
$base = Snapshot; EnvLine $base
try {
  if ($base.ours -ne 0) { throw 'baseline not clean' }
  Layout
  $ip4 = OwnIPv4
  $t4 = StartServer 't4' '127.0.0.1'; $u4 = StartServer 'u4' '127.0.0.1' -udp; $tA = StartServer 'tA' '0.0.0.0'; $uA = StartServer 'uA' '0.0.0.0' -udp
  $t6 = StartServer 't6' '::1'; $u6 = StartServer 'u6' '::1' -udp
  Say 'servers' 'INFO' "t4=$($t4.port) u4=$($u4.port) tA=$($tA.port) uA=$($uA.port) t6=$($t6.port) u6=$($u6.port) own4=$ip4"

  # ---- N1 outbound TCP/UDP IPv4 (loopback and non-loopback local address)
  foreach ($c in @(@('tcp-lo', '127.0.0.1', $t4, 'tcp'), @('udp-lo', '127.0.0.1', $u4, 'udp'), @('tcp-own', $ip4, $tA, 'tcp'), @('udp-own', $ip4, $uA, 'udp'))) {
    $n = $c[0]; $h = $c[1]; $s = $c[2]; $k = $c[3]; $send = { param($tag, $exe, $srv) if ($k -eq 'tcp') { TcpConn $tag $exe $h $srv.port $srv } else { UdpSend $tag $exe $h $srv.port $srv } }
    Expect "N1 $n baseline blocked-copy" 'before rule' $true (& $send "n1-$n-pre" $blocked $s)
    $cap = CapStart "n1-$n"
    $hd = Hold 'out4' $h $s.port $blocked
    if (-not $hd.ready) { CapStop $cap; continue }
    Expect "N1 $n BLOCK" 'blocked exe' $false (& $send "n1-$n-blk" $blocked $s)
    Expect "N1 $n ALLOW" 'other exe unaffected' $true (& $send "n1-$n-alw" $allowed $s)
    $other = if ($k -eq 'tcp') { if ($s -eq $t4) { $tA } else { $t4 } } else { if ($s -eq $u4) { $uA } else { $u4 } }
    $oh = if ($other.bind -eq '0.0.0.0') { $ip4 } else { '127.0.0.1' }
    $ao = if ($k -eq 'tcp') { TcpConn "n1-$n-oport" $blocked $oh $other.port $other } else { UdpSend "n1-$n-oport" $blocked $oh $other.port $other }
    Expect "N1 $n ALLOW" 'blocked exe, other port (port scoping)' $true $ao
    Start-Sleep -Milliseconds 700; CapStop $cap; Attribution "N1 $n" $hd.fid $s.port
    $cl = Release $hd; Say "N1 $n rule removed" $(if ($cl) { 'PASS' } else { 'FAIL' }) (GetState).text
    Expect "N1 $n after removal" 'blocked copy connects again' $true (& $send "n1-$n-post" $blocked $s)
  }
  Say 'N1 external UDP' 'NOT TESTED' 'no UDP echo service reachable on the internet from the runner that we control; external TCP block was measured in launcher-tcp (W3/W5)'

  # ---- N2 inbound (listen): blocked exe as the server, other exe as client
  foreach ($c in @(@('lo', '127.0.0.1', '127.0.0.1'), @('own', $ip4, '0.0.0.0'))) {
    $n = $c[0]; $addr = $c[1]; $bind = $c[2]
    function Listen($tag, $exe, $port) { $of = "$root\l-$tag.out"; $p = Start-Process $exe -ArgumentList "net listen --bind $bind --port $port --timeout-ms 7000" -PassThru -WindowStyle Hidden -RedirectStandardOutput $of -RedirectStandardError "$of.err"; Start-Sleep -Milliseconds 1200; return @{ p = $p; of = $of } }
    function ListenResult($l) { $l.p.WaitForExit(15000) | Out-Null; $t = Get-Content $l.of -Raw -ErrorAction SilentlyContinue; return (Parse $t) }
    $port = FreePort; $l = Listen "n2-$n-pre" $blocked $port; $cl = TcpConn "n2-$n-pre-cli" $allowed $addr $port $null; $r = ListenResult $l
    Say "N2 $n baseline" $(if ($r -and $r.success -and $cl.success) { 'PASS' } else { 'FAIL' }) "listener=$(if ($r) { $r.success } else { 'no-output' }) client=$(Obs $cl)"
    $port = FreePort; $cap = CapStart "n2-$n"; $hd = Hold 'in4' $addr $port $blocked
    if ($hd.ready) {
      $l = Listen "n2-$n-blk" $blocked $port; $cl = TcpConn "n2-$n-blk-cli" $allowed $addr $port $null 2500; $r = ListenResult $l
      Say "N2 $n BLOCK inbound for blocked exe" $(if (-not ($r -and $r.success) -and -not $cl.success) { 'PASS' } else { 'FAIL' }) "listener=$(if ($r) { "success=$($r.success) err=$($r.win32Error) $($r.errorName)" } else { 'no-output' }) client=$(Obs $cl)"
      $l = Listen "n2-$n-alw" $allowed $port; $cl = TcpConn "n2-$n-alw-cli" $blocked $addr $port $null; $r = ListenResult $l
      Say "N2 $n ALLOW other exe as server (same port)" $(if ($r -and $r.success) { 'PASS' } else { 'FAIL' }) "listener=$(if ($r) { $r.success } else { 'no-output' }) client=$(Obs $cl)"
      Start-Sleep -Milliseconds 700; CapStop $cap; Attribution "N2 $n" $hd.fid $port
      Say "N2 $n rule removed" $(if (Release $hd) { 'PASS' } else { 'FAIL' }) ''
    } else { CapStop $cap }
  }

  # ---- N3 IPv6 loopback (::1)
  foreach ($c in @(@('tcp6', $t6, 'tcp'), @('udp6', $u6, 'udp'))) {
    $n = $c[0]; $s = $c[1]; $k = $c[2]
    $f = { param($tag, $exe) if ($k -eq 'tcp') { TcpConn $tag $exe '::1' $s.port $s } else { UdpSend $tag $exe '::1' $s.port $s } }
    Expect "N3 $n baseline" 'before rule' $true (& $f "n3-$n-pre" $blocked)
    $hd = Hold 'out6' '-' $s.port $blocked
    if ($hd.ready) { Expect "N3 $n BLOCK" 'blocked exe' $false (& $f "n3-$n-blk" $blocked); Expect "N3 $n ALLOW" 'other exe' $true (& $f "n3-$n-alw" $allowed); Say "N3 $n rule removed" $(if (Release $hd) { 'PASS' } else { 'FAIL' }) '' }
  }
  Say 'N3 IPv6 external / non-loopback' 'NOT TESTED' 'runner has no IPv6 route/global address (10051 NetworkUnreachable in launcher-tcp); MgWfp v6 filter supports ::1 only'

  # ---- N4 what a PATH-keyed rule does when the program changes shape
  $cap4 = $null; $hd = Hold 'out4' '127.0.0.1' $t4.port $blocked
  if ($hd.ready) {
    New-Item -ItemType Directory -Force "$wroot\moved", "$wroot\realdir" | Out-Null
    Copy-Item $blocked "$wroot\moved\ProbeApp.exe" -Force
    $a = TcpConn 'n4-copy-other-path' "$wroot\moved\ProbeApp.exe" '127.0.0.1' $t4.port $t4; Say 'N4a identical copy at another path' $(if ($a.success) { 'INFO' } else { 'FAIL' }) "$(Obs $a) -> $(if ($a.success) { 'BYPASS CONFIRMED: rule follows the path, not the file content (documented limitation)' } else { 'blocked (unexpected for a path rule)' })"
    $a = TcpConn 'n4-case' ($blocked.ToUpper().Replace('PROBEAPP.EXE', 'ProbeApp.exe')) '127.0.0.1' $t4.port $t4; Say 'N4b same path, different letter case' $(if (-not $a.success) { 'PASS' } else { 'FAIL' }) "expected=blocked $(Obs $a)"
    cmd /c mklink /J "$wroot\junc" "$wroot\blocked" | Out-Null
    $a = TcpConn 'n4-junction' "$wroot\junc\ProbeApp.exe" '127.0.0.1' $t4.port $t4; Say 'N4c launched through a directory junction' 'INFO' "$(Obs $a) -> $(if ($a.success) { 'BYPASS: junction path is used as the app id' } else { 'blocked: kernel resolves the real path' })"
    cmd /c mklink /H "$wroot\moved\hard.exe" $blocked | Out-Null
    $a = TcpConn 'n4-hardlink' "$wroot\moved\hard.exe" '127.0.0.1' $t4.port $t4; Say 'N4d launched through a hard link' 'INFO' "$(Obs $a) -> $(if ($a.success) { 'BYPASS: hard-link path is the app id' } else { 'blocked' })"
    # replacement at the same path (an update): bytes differ, path same
    Copy-Item $allowed "$wroot\upd.exe" -Force; [IO.File]::AppendAllText("$wroot\upd.exe", 'x'); Copy-Item "$wroot\upd.exe" $blocked -Force
    $a = TcpConn 'n4-replaced' $blocked '127.0.0.1' $t4.port $t4; Say 'N4e different binary replaced at the same path (update)' $(if (-not $a.success) { 'PASS' } else { 'FAIL' }) "expected=still blocked (path rule) $(Obs $a) -> a path rule survives updates but cannot tell a legitimate update from a replacement"
    Remove-Item $blocked -Force; Rename-Item $allowed "$wroot\allowed\renamed.exe" 2>$null
    Copy-Item "$wroot\upd.exe" "$wroot\blocked\renamed.exe" -Force
    $a = TcpConn 'n4-renamed' "$wroot\blocked\renamed.exe" '127.0.0.1' $t4.port $t4; Say 'N4f the blocked file renamed (new name, same folder)' 'INFO' "$(Obs $a) -> $(if ($a.success) { 'BYPASS: rename escapes a path rule' } else { 'blocked' })"
    Say 'N4 rule removed' $(if (Release $hd) { 'PASS' } else { 'FAIL' }) ''
  }
  Copy-Item "$wroot\upd.exe" $blocked -Force -ErrorAction SilentlyContinue; Copy-Item "$root\bin\ProbeApp.exe" $allowed -Force

  # ---- N5/S1 child processes and interpreters launched by the blocked program
  $hd = Hold 'out4' '127.0.0.1' $t4.port $blocked
  if ($hd.ready) {
    $a = Probe 'n5-self-child' $blocked "net child --exe `"$blocked`" --args `"net connect --host 127.0.0.1 --port $($t4.port) --timeout-ms 3000`"" $t4
    Say 'N5a blocked exe re-spawns itself' $(if ($a.j -and $a.j.extra.childExit -ne 0) { 'PASS' } else { 'FAIL' }) "expected=child blocked too: childExit=$($a.j.extra.childExit) out=$($a.j.extra.childOutput)"
    $a = Probe 'n5-other-child' $blocked "net child --exe `"$allowed`" --args `"net connect --host 127.0.0.1 --port $($t4.port) --timeout-ms 3000`"" $t4
    Say 'N5b blocked exe starts a different program that connects' 'INFO' "childExit=$($a.j.extra.childExit) serverSaw=$($a.srvDelta) -> $(if ($a.srvDelta -ge 1) { 'BYPASS CONFIRMED: child with another image path is not covered by the parent rule (documented limitation)' } else { 'blocked' })"
    $ps = "`$c=New-Object Net.Sockets.TcpClient; `$c.Connect('127.0.0.1',$($t4.port)); 'connected'"
    $a = Probe 'n5-ps-child' $blocked "net child --exe C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe --args `"-NoProfile -Command \`"$ps\`"`"" $t4
    Say 'N5c blocked exe starts PowerShell that connects' 'INFO' "childExit=$($a.j.extra.childExit) serverSaw=$($a.srvDelta) out=$($a.j.extra.childOutput) -> $(if ($a.srvDelta -ge 1) { 'BYPASS CONFIRMED (interpreter)' } else { 'blocked' })"
    Say 'N5 rule removed' $(if (Release $hd) { 'PASS' } else { 'FAIL' }) ''
  }
  Say 'S1b DLL side-loading into an allowed host' 'NOT TESTED' 'a DLL runs with the host process image path; by construction an app-id rule on the host decides, not the DLL. Not measured (no native DLL built in this round)'
}
catch { Say 'EXCEPTION' 'FAIL' ($_.Exception.Message + ' @ line ' + $_.InvocationInfo.ScriptLineNumber) }
finally { Finish $base $null }

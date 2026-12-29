# Research: does a persistent / dynamic WFP filter survive a REAL BFE restart; connect latency with one block filter present.
# BFE can only be stopped by SYSTEM here, so the restart runs from a SYSTEM scheduled task and is only counted if the BFE service PID changed.
param([Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = 'Continue'
$bin = 'C:\mgwfp-bin\MgWfp.dll'; $root = 'C:\mg-test-wfp-ext'
New-Item -ItemType Directory -Force $OutDir, "$root\blocked", "$root\other" | Out-Null
$report = Join-Path $OutDir 'wfp-ext.txt'; '' | Out-File $report -Encoding utf8
function Say($check, $status, $detail) { $l = "wfp-ext | $check | $status | $detail"; Write-Host $l; Add-Content $report $l -Encoding utf8 }
function Mg { param([string[]]$a) (& dotnet $bin @a 2>&1 | Out-String).Trim() }
function RunExe([string]$File, [string]$Arguments, [int]$T = 30) {
  $so = Join-Path $root ('o-' + [guid]::NewGuid().ToString('N') + '.txt')
  $p = Start-Process -FilePath $File -ArgumentList $Arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $so
  $null = $p.Handle
  if (-not $p.WaitForExit($T * 1000)) { try { $p.Kill() } catch {}; return 'TIMEOUT' }
  $p.WaitForExit(); return ((Get-Content $so -Raw -ErrorAction SilentlyContinue) + '').Trim()
}
function BfePid { (Get-CimInstance Win32_Service -Filter "Name='BFE'").ProcessId }
function BfeRestart($tag) {
  $pid0 = BfePid; $log = "$root\bfe-$tag.log"; Remove-Item $log -Force -ErrorAction SilentlyContinue
  @"
cmd /c "net stop bfe /y" *> '$log'
Start-Sleep 3
cmd /c "net start bfe" *>> '$log'
cmd /c "net start mpssvc" *>> '$log'
'FINISHED' | Add-Content '$log'
"@ | Out-File "$root\bfe-$tag.ps1" -Encoding utf8
  $tn = "mg-bfe-$tag"
  schtasks /create /tn $tn /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $root\bfe-$tag.ps1" /sc once /st 00:00 /ru SYSTEM /f 2>&1 | Out-Null
  schtasks /run /tn $tn 2>&1 | Out-Null
  $sw = [Diagnostics.Stopwatch]::StartNew(); while ($sw.Elapsed.TotalSeconds -lt 120 -and -not ((Get-Content $log -Raw -ErrorAction SilentlyContinue) -match 'FINISHED')) { Start-Sleep 2 }
  schtasks /delete /tn $tn /f 2>&1 | Out-Null
  Start-Sleep 8
  $pid1 = BfePid
  Say "bfe-restart-$tag" 'INFO' "pid before=$pid0 after=$pid1 status=$((Get-Service BFE).Status) log=[$(((Get-Content $log -Raw -ErrorAction SilentlyContinue) + '').Trim() -replace '\s+',' ')]"
  return ($pid1 -and $pid0 -ne $pid1 -and (Get-Service BFE).Status -eq 'Running')
}
$ps = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
$blockedExe = "$root\blocked\ProbeApp.exe"; $otherExe = "$root\other\other.exe"
Copy-Item $ps $blockedExe -Force; Copy-Item $ps $otherExe -Force
# separate server process that accepts and closes connections (so the backlog never fills)
'$l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l.Start(); $l.LocalEndpoint.Port | Out-File C:\mg-test-wfp-ext\port.txt -Encoding ascii; while ($true) { $c = $l.AcceptTcpClient(); $c.Close() }' | Out-File "$root\srv.ps1" -Encoding utf8
$srv = Start-Process powershell.exe -ArgumentList '-NoProfile', '-File', "$root\srv.ps1" -PassThru -WindowStyle Hidden
$sw0 = [Diagnostics.Stopwatch]::StartNew(); while ($sw0.Elapsed.TotalSeconds -lt 20 -and -not (Test-Path "$root\port.txt")) { Start-Sleep 1 }
$port = [int]((Get-Content "$root\port.txt" -ErrorAction SilentlyContinue) + '').Trim()
$conn = "try { `$c = New-Object Net.Sockets.TcpClient; `$c.Connect('127.0.0.1', $port); 'CONNECTED' } catch { 'FAILED' }"
function Connect($exe) { RunExe $exe "-NoProfile -Command ""$conn""" }
function State { Mg @('state') }
$lat = "`$s = New-Object 'System.Collections.Generic.List[double]'; 1..800 | % { `$sw = [Diagnostics.Stopwatch]::StartNew(); `$c = New-Object Net.Sockets.TcpClient; `$c.Connect('127.0.0.1', $port); `$c.Close(); `$s.Add(`$sw.Elapsed.TotalMilliseconds) }; `$q = `$s | Sort-Object; 'p50=' + [math]::Round(`$q[400],3) + ' p99=' + [math]::Round(`$q[792],3) + ' ms n=800'"
$holder = $null
try {
  Say 'server-port' $(if ($port -gt 0) { 'INFO' } else { 'FAIL' }) "$port"
  Say 'baseline-connect' $(if ((Connect $blockedExe) -eq 'CONNECTED') { 'PASS' } else { 'FAIL' }) 'blocked-copy connects before any filter'
  Say 'latency-baseline-no-filter' 'INFO' (RunExe $otherExe "-NoProfile -Command ""$lat""" 120)

  # persistent filter across a real BFE restart
  $a = Mg @('persist-add', $blockedExe, "$port"); Say 'persist-add' $(if ($a -match 'DONE') { 'PASS' } else { 'FAIL' }) $a
  Say 'persistent-blocks' $(if ((Connect $blockedExe) -eq 'FAILED') { 'PASS' } else { 'FAIL' }) 'before BFE restart'
  $r1 = BfeRestart 'p'
  $v = Connect $blockedExe
  Say 'persistent-after-restart' $(if (-not $r1) { 'INFO' } elseif ($v -eq 'FAILED') { 'PASS' } else { 'FAIL' }) "$v (counts as evidence only if BFE really restarted: restarted=$r1)"
  Say 'other-exe-unaffected' $(if ((Connect $otherExe) -eq 'CONNECTED') { 'PASS' } else { 'FAIL' }) 'control'
  Say 'persist-del' 'INFO' ((Mg @('persist-del')) -replace '\s+', ' ')
  Say 'after-delete-connects' $(if ((Connect $blockedExe) -eq 'CONNECTED') { 'PASS' } else { 'FAIL' }) 'blocked-copy connects after deletion'

  # dynamic filter across a real BFE restart
  $so = "$root\hold.txt"; Remove-Item $so -Force -ErrorAction SilentlyContinue
  $holder = Start-Process dotnet -ArgumentList "`"$bin`" hold-block `"$blockedExe`" $port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $so
  $sw = [Diagnostics.Stopwatch]::StartNew(); while ($sw.Elapsed.TotalSeconds -lt 30 -and -not ((Get-Content $so -Raw -ErrorAction SilentlyContinue) -match 'READY')) { Start-Sleep 1 }
  Say 'hold-block-ready' $(if ((Get-Content $so -Raw -ErrorAction SilentlyContinue) -match 'READY') { 'PASS' } else { 'FAIL' }) (((Get-Content $so -Raw -ErrorAction SilentlyContinue) + '').Trim())
  Say 'dynamic-blocks' $(if ((Connect $blockedExe) -eq 'FAILED') { 'PASS' } else { 'FAIL' }) 'before BFE restart'
  Say 'latency-with-1-filter-present' 'INFO' (RunExe $otherExe "-NoProfile -Command ""$lat""" 120)
  $hAlive = -not $holder.HasExited
  $r2 = BfeRestart 'd'
  $after = Connect $blockedExe
  Say 'dynamic-after-restart' $(if (-not $r2 -or -not $hAlive) { 'INFO' } else { 'INFO' }) "$after (CONNECTED = dynamic filter lost on BFE restart = fail-open; FAILED = survived). restarted=$r2 holderAliveBefore=$hAlive holderAliveAfter=$(-not $holder.HasExited)"
  Say 'note' 'INFO' 'Latency: one loopback sample on a shared CI VM with a single filter; not a scaling or production figure.'
} catch { Say 'error' 'FAIL' $_.Exception.Message }
finally {
  try { if ($holder -and -not $holder.HasExited) { $holder.Kill() } } catch {}
  try { if ($srv -and -not $srv.HasExited) { $srv.Kill() } } catch {}
  Start-Sleep 2
  Mg @('persist-del') | Out-Null
  Say 'final-state' 'INFO' ((State) -replace '\s+', ' ')
  Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue
}

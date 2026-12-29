# Research: BFE restart vs persistent/dynamic filters, and connect latency with one block filter present. Needs elevated Windows PowerShell 5.1 and a built MgWfp (C:\mgwfp-bin).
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
$ps = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
$blockedExe = "$root\blocked\ProbeApp.exe"; $otherExe = "$root\other\other.exe"
Copy-Item $ps $blockedExe -Force; Copy-Item $ps $otherExe -Force
$l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l.Start(); $port = $l.LocalEndpoint.Port
$conn = "try { `$c = New-Object Net.Sockets.TcpClient; `$c.Connect('127.0.0.1', $port); 'CONNECTED' } catch { 'FAILED' }"
function Connect($exe) { RunExe $exe "-NoProfile -Command ""$conn""" }
function State { Mg @('state') }
$holder = $null
try {
  Say 'baseline-connect' $(if ((Connect $blockedExe) -eq 'CONNECTED') { 'PASS' } else { 'FAIL' }) 'blocked-copy connects before any filter'
  Say 'state-baseline' 'INFO' (State)

  # --- persistent filter across a BFE restart
  $a = Mg @('persist-add', $blockedExe, "$port"); Say 'persist-add' $(if ($a -match 'DONE') { 'PASS' } else { 'FAIL' }) $a
  Say 'persistent-blocks' $(if ((Connect $blockedExe) -eq 'FAILED') { 'PASS' } else { 'FAIL' }) 'before BFE restart'
  $o = (cmd /c 'net stop bfe /y 2>&1' | Out-String).Trim() -replace '\s+', ' '; Say 'bfe-stop' 'INFO' $o
  Start-Sleep 3
  $during = Connect $blockedExe
  Say 'during-bfe-stopped-blocked-copy' 'INFO' "$during (what happens while BFE is down; filters are not enforced without BFE by default, informational)"
  $o = (cmd /c 'net start bfe 2>&1 & net start mpssvc 2>&1' | Out-String).Trim() -replace '\s+', ' '; Say 'bfe-start' 'INFO' $o
  Start-Sleep 8
  Say 'bfe-running' $(if ((Get-Service BFE).Status -eq 'Running') { 'PASS' } else { 'FAIL' }) "$((Get-Service BFE).Status)"
  Say 'persistent-survives-bfe-restart' $(if ((Connect $blockedExe) -eq 'FAILED') { 'PASS' } else { 'FAIL' }) 'blocked-copy still blocked after BFE restart'
  Say 'other-exe-unaffected' $(if ((Connect $otherExe) -eq 'CONNECTED') { 'PASS' } else { 'FAIL' }) 'control'
  Say 'persist-del' 'INFO' (Mg @('persist-del') -replace '\s+', ' ')
  Say 'after-delete-connects' $(if ((Connect $blockedExe) -eq 'CONNECTED') { 'PASS' } else { 'FAIL' }) 'blocked-copy connects after deletion'

  # --- dynamic filter across a BFE restart (fail-open expectation)
  $so = "$root\hold.txt"; Remove-Item $so -Force -ErrorAction SilentlyContinue
  $holder = Start-Process dotnet -ArgumentList "`"$bin`" hold-block `"$blockedExe`" $port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $so
  $sw = [Diagnostics.Stopwatch]::StartNew(); while ($sw.Elapsed.TotalSeconds -lt 30 -and -not ((Get-Content $so -Raw -ErrorAction SilentlyContinue) -match 'READY')) { Start-Sleep 1 }
  Say 'hold-block-ready' $(if ((Get-Content $so -Raw -ErrorAction SilentlyContinue) -match 'READY') { 'PASS' } else { 'FAIL' }) ((Get-Content $so -Raw -ErrorAction SilentlyContinue) + '').Trim()
  Say 'dynamic-blocks' $(if ((Connect $blockedExe) -eq 'FAILED') { 'PASS' } else { 'FAIL' }) 'before BFE restart'
  # latency with one block filter present, measured from a DIFFERENT exe
  $lat = "`$s = New-Object 'System.Collections.Generic.List[double]'; 1..800 | % { `$sw = [Diagnostics.Stopwatch]::StartNew(); `$c = New-Object Net.Sockets.TcpClient; `$c.Connect('127.0.0.1', $port); `$c.Close(); `$s.Add(`$sw.Elapsed.TotalMilliseconds) }; `$q = `$s | Sort-Object; 'p50=' + [math]::Round(`$q[400],3) + ' p99=' + [math]::Round(`$q[792],3) + ' ms n=800'"
  Say 'latency-with-1-filter-present' 'INFO' (RunExe $otherExe "-NoProfile -Command ""$lat""" 120)
  $o = (cmd /c 'net stop bfe /y 2>&1' | Out-String).Trim() -replace '\s+', ' '; Say 'bfe-stop-2' 'INFO' $o
  Start-Sleep 3
  $o = (cmd /c 'net start bfe 2>&1 & net start mpssvc 2>&1' | Out-String).Trim() -replace '\s+', ' '; Say 'bfe-start-2' 'INFO' $o
  Start-Sleep 8
  $after = Connect $blockedExe
  Say 'dynamic-after-bfe-restart' 'INFO' "$after (CONNECTED = the dynamic filter was lost: fail-open; FAILED = it survived)"
  Say 'holder-still-running' 'INFO' "$(-not $holder.HasExited)"
  try { if (-not $holder.HasExited) { $holder.Kill() } } catch {}
  Start-Sleep 2
  Say 'latency-baseline-no-filter' 'INFO' (RunExe $otherExe "-NoProfile -Command ""$lat""" 120)
  Say 'note' 'INFO' 'Latency is a single-filter loopback sample on a shared CI VM, not a scaling or production figure.'
} catch { Say 'error' 'FAIL' $_.Exception.Message }
finally {
  try { if ($holder -and -not $holder.HasExited) { $holder.Kill() } } catch {}
  Mg @('persist-del') | Out-Null
  $l.Stop()
  Say 'final-state' 'INFO' (State)
  Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue
}

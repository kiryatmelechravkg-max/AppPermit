# PoC-3: per-application Exploit Protection (IFEO MitigationOptions) via Set-ProcessMitigation. Research only.
# Only private, uniquely named test image names are configured (appermit_poc_*.exe). Nothing global is touched; every key we create is removed and verified in the cleanup.
param([Parameter(Mandatory)][string]$OutDir, [string]$Pub = 'C:\mg-pub')
$ErrorActionPreference = 'Continue'
$root = 'C:\mg-poc3'; $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
New-Item -ItemType Directory -Force $OutDir, "$OutDir\raw", $root | Out-Null
$Report = Join-Path $OutDir 'report.txt'; '' | Out-File $Report -Encoding utf8
function Say($c, $s, $d) { $l = "poc | $c | $s | $d"; Write-Host $l; Add-Content $Report $l -Encoding utf8 }
function IfeoNames { @(Get-ChildItem $ifeo -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName } | Sort-Object) -join ';' }
function SysMit { try { (Get-ProcessMitigation -System | ConvertTo-Json -Depth 6 -Compress) } catch { "ERR $($_.Exception.Message)" } }
function SetMit($name, $enable) { try { Set-ProcessMitigation -Name $name -Enable $enable -ErrorAction Stop; return $null } catch { return $_.Exception.Message } }
function GetMit($name) { try { Get-ProcessMitigation -Name $name -ErrorAction Stop } catch { $null } }
function Parse($t) { try { $t | ConvertFrom-Json } catch { $null } }
function Bit($v, $b) { if ($null -eq $v) { return $null }; return [bool]([uint32]$v -band (1 -shl $b)) }
$script:n = 0
function RunPoc($exe, $cmdArgs, $timeoutMs = 30000) {
  $script:n++; $of = "$root\o$($script:n).json"
  try { $p = Start-Process $exe -ArgumentList "$cmdArgs --out `"$of`"" -PassThru -WindowStyle Hidden -ErrorAction Stop } catch { return @{ started = $false; err = $_.Exception.Message; j = $null; exit = $null } }
  $null = $p.Handle; $done = $p.WaitForExit($timeoutMs); if (-not $done) { try { $p.Kill() } catch {} }
  $t = if (Test-Path $of) { Get-Content $of -Raw } else { $null }
  return @{ started = $true; err = $null; j = (Parse $t); exit = $(if ($done) { $p.ExitCode } else { 'timeout' }); raw = $t }
}
$names = @('appermit_poc_a.exe', 'appermit_poc_a2.exe', 'appermit_poc_d.exe', 'appermit_poc_zz.exe', 'appermit_poc_p.exe', 'appermit_poc_child.exe', 'appermit_poc_sig.exe', 'appermit_poc_b.exe', 'appermit_poc_bad.exe')
$src = "$Pub\PocTool\PocTool.exe"
$ifeoBefore = IfeoNames; $sysBefore = SysMit
$os = Get-CimInstance Win32_OperatingSystem
Say 'env' 'INFO' "os=$($os.Caption) build=$($os.BuildNumber) user=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) psVersion=$($PSVersionTable.PSVersion)"
try {
  if (-not (Get-Command Set-ProcessMitigation -ErrorAction SilentlyContinue)) { Say 'P3-0 Set-ProcessMitigation available' 'NOT TESTED' 'cmdlet missing (ProcessMitigations module not loadable in this shell)'; throw 'no cmdlet' }
  Say 'P3-0 Set-ProcessMitigation / Get-ProcessMitigation available' 'PASS' ((Get-Command Set-ProcessMitigation).Source + ' ' + (Get-Command Set-ProcessMitigation).ModuleName)
  foreach ($d in 'a', 'a2', 'b', 'd', 'd2', 'z', 'p', 'ch', 's', 'bad') { New-Item -ItemType Directory -Force "$root\$d" | Out-Null }
  $A = "$root\a\appermit_poc_a.exe"; $A2 = "$root\a2\appermit_poc_a.exe"; $B = "$root\b\appermit_poc_b.exe"; $D = "$root\d\appermit_poc_d.exe"; $D2 = "$root\d2\appermit_poc_d.exe"
  $Z = "$root\z\appermit_poc_zz.exe"; $P = "$root\p\appermit_poc_p.exe"; $CH = "$root\ch\appermit_poc_child.exe"; $S = "$root\s\appermit_poc_sig.exe"; $BAD = "$root\bad\appermit_poc_bad.exe"
  New-Item -ItemType Directory -Force "$root\d2" | Out-Null
  foreach ($t in $A, $A2, $B, $D, $D2, $Z, $P, $CH, $S, $BAD) { Copy-Item $src $t -Force }

  # ---- baseline: nothing configured -> spawn works
  $r = RunPoc $A 'spawn-test'; Say 'P3-1 baseline (no policy): app can create a child process' $(if ($r.j -and $r.j.spawned) { 'PASS' } else { 'FAIL' }) "json=$($r.raw)"

  # ---- running-before-policy instance
  $pre = Start-Process $A -ArgumentList "wait-then-spawn --after-ms 9000 --out `"$root\pre.json`"" -PassThru -WindowStyle Hidden; $null = $pre.Handle
  Start-Sleep -Milliseconds 1500
  $e = SetMit 'appermit_poc_a.exe' @('DisallowChildProcessCreation')
  Say 'P3-2a Set-ProcessMitigation -Name appermit_poc_a.exe -Enable DisallowChildProcessCreation' $(if ($null -eq $e) { 'PASS' } else { 'FAIL' }) "error=$e"
  $m = GetMit 'appermit_poc_a.exe'; $reg = Get-ItemProperty "$ifeo\appermit_poc_a.exe" -ErrorAction SilentlyContinue
  Say 'P3-2b policy read back (API state only)' $(if ($m -and "$($m.ChildProcess.DisallowChildProcessCreation)" -eq 'ON') { 'PASS' } else { 'FAIL' }) "Get-ProcessMitigation ChildProcess.DisallowChildProcessCreation=$($m.ChildProcess.DisallowChildProcessCreation); IFEO key exists=$([bool]$reg) MitigationOptions=$(if ($reg.MitigationOptions) { ($reg.MitigationOptions | ForEach-Object { '{0:X2}' -f $_ }) -join '' } else { 'none' })"
  $pre.WaitForExit(20000) | Out-Null; $pj = Parse (Get-Content "$root\pre.json" -Raw -ErrorAction SilentlyContinue)
  Say 'P3-3 process started BEFORE the policy is unaffected (policy applies at creation only)' $(if ($pj -and $pj.spawned) { 'PASS' } else { 'FAIL' }) "running-instance result=$((Get-Content "$root\pre.json" -Raw -ErrorAction SilentlyContinue))"

  # ---- effect on a process created after the policy (behaviour + in-process policy query)
  $r = RunPoc $A 'spawn-test'
  Say 'P3-4a new instance: CreateProcess of a child is denied by the kernel' $(if ($r.j -and -not $r.j.spawned) { 'PASS' } else { 'FAIL' }) "json=$($r.raw)"
  Say 'P3-4b new instance: GetProcessMitigationPolicy(ChildProcess) inside the process reports NoChildProcessCreation' $(if ($r.j -and (Bit $r.j.mit.childFlags 0)) { 'PASS' } else { 'FAIL' }) "childFlags=$($r.j.mit.childFlags)"
  $live = Start-Process $A -ArgumentList "sleep --ms 12000" -PassThru -WindowStyle Hidden; Start-Sleep -Milliseconds 1500
  $lm = try { Get-ProcessMitigation -Id $live.Id -ErrorAction Stop } catch { $null }
  Say 'P3-4c Get-ProcessMitigation -Id <running pid> shows the policy applied to the live process' $(if ($lm -and "$($lm.ChildProcess.DisallowChildProcessCreation)" -eq 'ON') { 'PASS' } else { 'FAIL' }) "value=$($lm.ChildProcess.DisallowChildProcessCreation)"
  try { $live.Kill() } catch {}

  # ---- negative tests
  $r = RunPoc $B 'spawn-test'; Say 'P3-5a negative: different file name is not affected' $(if ($r.j -and $r.j.spawned -and -not (Bit $r.j.mit.childFlags 0)) { 'PASS' } else { 'FAIL' }) "json=$($r.raw)"
  $r = RunPoc $A2 'spawn-test'; Say 'P3-5b same file name in a different directory (policy set by NAME)' 'INFO' "spawned=$($r.j.spawned) childFlags=$($r.j.mit.childFlags) (spawned=false = policy matches by file name regardless of directory)"
  $r = RunPoc $Z 'spawn-test'; Say 'P3-5c byte-identical copy under another file name' $(if ($r.j -and $r.j.spawned) { 'PASS' } else { 'FAIL' }) "spawned=$($r.j.spawned) (PASS = confirmed bypass by renaming; identity is the image file name)"

  # ---- name vs full path
  $before = IfeoNames; $e = SetMit $D @('DisallowChildProcessCreation'); $after = IfeoNames
  Say 'P3-6a Set-ProcessMitigation -Name <full path> accepted' $(if ($null -eq $e) { 'PASS' } else { 'FAIL' }) "error=$e; IFEO subkeys added: [$((Compare-Object ($before -split ';') ($after -split ';') | ForEach-Object { $_.InputObject }) -join ';')]"
  $r1 = RunPoc $D 'spawn-test'; $r2 = RunPoc $D2 'spawn-test'
  Say 'P3-6b policy set by FULL PATH: that exact path' 'INFO' "spawned=$($r1.j.spawned) childFlags=$($r1.j.mit.childFlags)"
  Say 'P3-6c policy set by FULL PATH: same file name, other directory' 'INFO' "spawned=$($r2.j.spawned) childFlags=$($r2.j.mit.childFlags) (spawned=true = path-qualified entry did not match the other directory)"

  # ---- child processes: are the parent's mitigations inherited?
  $e = SetMit 'appermit_poc_p.exe' @('DisableExtensionPoints')
  $r = RunPoc $P "mit-chain --child `"$CH`""
  Say 'P3-7a DisableExtensionPoints applied to the parent image' $(if ($null -eq $e -and $r.j -and (Bit $r.j.self.extPointFlags 0)) { 'PASS' } else { 'FAIL' }) "setError=$e parent extPointFlags=$($r.j.self.extPointFlags)"
  Say 'P3-7b a child with a different image name does NOT inherit that per-image policy' $(if ($r.j -and $r.j.child -and -not (Bit $r.j.child.extPointFlags 0)) { 'PASS' } else { 'FAIL' }) "childExit=$($r.j.childExit) child extPointFlags=$($r.j.child.extPointFlags) childStartError=$($r.j.childStartError)"

  # ---- effect at creation: block non-Microsoft-signed images on a private copy
  $e = SetMit 'appermit_poc_sig.exe' @('MicrosoftSignedOnly')
  $r = RunPoc $S 'mit-report' 20000
  Say 'P3-8 MicrosoftSignedOnly on an unsigned test image: launch is stopped at creation' $(if ($null -ne $e) { 'NOT TESTED' } elseif (-not $r.started -or -not $r.j) { 'PASS' } else { 'FAIL' }) "setError=$e started=$($r.started) startError=$($r.err) exit=$($r.exit) output=$($r.raw) (PASS = image did not run to completion)"

  # ---- failure signalling
  $e = SetMit 'appermit_poc_bad.exe' @('NotARealMitigationName')
  Say 'P3-9 invalid mitigation name is reported as an error (no silent success)' $(if ($e) { 'PASS' } else { 'FAIL' }) "error=$e"
  $e2 = SetMit 'appermit_poc_bad.exe' @('DisallowChildProcessCreation'); Remove-Item "$root\bad" -Recurse -Force -ErrorAction SilentlyContinue
  Say 'P3-9b policy for a name whose file does not exist (no validation of the image)' 'INFO' "error=$e2 ifeoKeyCreated=$(Test-Path "$ifeo\appermit_poc_bad.exe")"

  # ---- remove: reliable?
  $rm = $null; try { Set-ProcessMitigation -Name 'appermit_poc_a.exe' -Remove -ErrorAction Stop } catch { $rm = $_.Exception.Message }
  $m = GetMit 'appermit_poc_a.exe'; $r = RunPoc $A 'spawn-test'; $keyLeft = Test-Path "$ifeo\appermit_poc_a.exe"
  Say 'P3-10 Set-ProcessMitigation -Remove: next launch is unrestricted again' $(if ($null -eq $rm -and $r.j -and $r.j.spawned -and -not (Bit $r.j.mit.childFlags 0)) { 'PASS' } else { 'FAIL' }) "removeError=$rm spawned=$($r.j.spawned) ChildProcess.Disallow=$($m.ChildProcess.DisallowChildProcessCreation) ifeoKeyStillThere=$keyLeft"
} catch { Say 'poc3 fatal' 'FAIL' $_.Exception.Message }
finally {
  # cleanup: remove our policies, delete only the IFEO keys we created, verify the machine is as before
  Get-Process | Where-Object { $_.Path -like "$root\*" } | Stop-Process -Force -ErrorAction SilentlyContinue
  foreach ($n in $names) { try { Set-ProcessMitigation -Name $n -Remove -ErrorAction SilentlyContinue } catch {}; }
  Get-ChildItem $ifeo -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'appermit_poc_*' -or $_.PSChildName -like "*appermit_poc*" } | ForEach-Object { Remove-Item $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Seconds 1
  Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue
  $ifeoAfter = IfeoNames; $sysAfter = SysMit
  Say 'S1 IFEO subkeys identical to the state before the test' $(if ($ifeoAfter -eq $ifeoBefore) { 'PASS' } else { 'FAIL' }) "before=[$ifeoBefore] after=[$ifeoAfter]"
  Say 'S2 system-wide mitigation settings unchanged (Get-ProcessMitigation -System)' $(if ($sysAfter -eq $sysBefore) { 'PASS' } else { 'FAIL' }) "equal=$($sysAfter -eq $sysBefore)"
  Say 'S3 temp dir removed' $(if (-not (Test-Path $root)) { 'PASS' } else { 'FAIL' }) ''
}

# launcher-tcp: real TCP from inside an AppContainer started by the AppPermit launcher chain
# (SYSTEM task -> user-session launcher -> CreateProcessW + SECURITY_CAPABILITIES), plus WFP block/allow checks.
# Research only. No driver, no global policy change (no loopback exemption, no firewall change). Everything created is removed in finally.
param([Parameter(Mandatory)][string]$OutDir, [string]$Pub = 'C:\mg-lt-pub', [string]$MgWfp = 'C:\mgwfp-bin\MgWfp.exe')
$ErrorActionPreference = 'Continue'
$root = 'C:\mg-lt'; $wroot = 'C:\mg-test-wfp-lt'; $acName = 'mg.launcher.tcp'; $taskName = 'MgLtStart'
New-Item -ItemType Directory -Force $OutDir, "$OutDir\raw" | Out-Null
$report = Join-Path $OutDir 'launcher-tcp.txt'; '' | Out-File $report -Encoding utf8
function Say($c, $s, $d) { $l = "launcher-tcp | $c | $s | $d"; Write-Host $l; Add-Content $report $l -Encoding utf8 }
Add-Type -AssemblyName System.Xml.Linq
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class LtProf {
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int CreateAppContainerProfile(string n, string d, string desc, IntPtr caps, uint cc, out IntPtr sid);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeriveAppContainerSidFromAppContainerName(string n, out IntPtr sid);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeleteAppContainerProfile(string n);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool ConvertSidToStringSid(IntPtr sid, out string s);
}
'@
$Ev = New-Object System.Collections.ArrayList
$script:Drops = @(); $script:FMap = @{}; $script:seq = 0
$myUser = [Security.Principal.WindowsIdentity]::GetCurrent(); $mySid = $myUser.User.Value
$exSess = (Get-Process explorer -ErrorAction SilentlyContinue | Select-Object -First 1).SessionId; if ($null -eq $exSess) { $exSess = 1 }
$INET = 'S-1-15-3-1'; $PRIV = 'S-1-15-3-3'
$servers = @{}; $holder = $null; $capActive = $false; $acSid = $null; $launcherPid = 0

function NowIso { [DateTime]::UtcNow.ToString('o') }
function GetState { $t = (& $MgWfp state 2>&1 | Out-String); $m = [regex]::Match($t, 'filters_ours=(\d+)'); return @{ text = ($t -replace '\s+', ' ').Trim(); ours = $(if ($m.Success) { [int]$m.Groups[1].Value } else { -1 }) } }
function Snapshot {
  $lb = (& CheckNetIsolation.exe LoopbackExempt -s 2>&1 | Out-String) -replace '\s+', ' '
  $et = @(logman query -ets 2>&1 | Select-String -Pattern 'wfp' -SimpleMatch).Count
  $fw = @(Get-NetFirewallRule -ErrorAction SilentlyContinue).Count
  $st = GetState
  return @{ loopback = $lb.Trim(); wfpEtw = $et; fwRules = $fw; ours = $st.ours; state = $st.text }
}
function Accepts($s) { if (-not $s -or -not (Test-Path $s.log)) { return 0 }; @(Select-String -Path $s.log -Pattern '"event":"accept"' -SimpleMatch -ErrorAction SilentlyContinue).Count }
function StartServer($tag, $bind) {
  $rf = "$root\srv\$tag.ready"; $lf = "$root\srv\$tag.log"
  $p = Start-Process "$root\bin\NetServer.exe" -ArgumentList "--log `"$lf`" --bind $bind --port 0 --ready-file `"$rf`" --duration-ms 1500000" -PassThru -WindowStyle Hidden
  for ($i = 0; $i -lt 100 -and -not (Test-Path $rf); $i++) { Start-Sleep -Milliseconds 100 }
  if (Test-Path $rf) { return @{ p = $p; port = [int]((Get-Content $rf -Raw).Trim()); log = $lf; bind = $bind } }
  try { $p.Kill() } catch {}; return $null
}
function Parse($txt) { try { return ($txt | ConvertFrom-Json) } catch { return $null } }

function AcRun($tag, $caps, $exe, $argStr, $waitMs = 25000, $via = 'direct') {
  $script:seq++; $id = ('{0:D3}-{1}' -f $script:seq, $tag); $of = "$root\out\$id.txt"
  # via: direct = launcher creates the exe itself with an inherited stdout handle (no cmd.exe); cmd = cmd.exe /c redirect; detached = direct + DETACHED_PROCESS
  switch ($via) {
    'cmd' { $cmd = "C:\Windows\System32\cmd.exe /c $exe $argStr > $of 2>&1"; $so = ''; $fl = 0 }
    'detached' { $cmd = "$exe $argStr"; $so = $of; $fl = 0x8 }
    default { $cmd = "$exe $argStr"; $so = $of; $fl = 0x08000000 }
  }
  $req = [ordered]@{ id = $id; sid = $acSid; caps = @($caps); cmd = $cmd; waitMs = $waitMs; stdout = $so; flags = $fl }
  ($req | ConvertTo-Json) | Out-File "$root\req\$id.tmp" -Encoding ascii; Move-Item "$root\req\$id.tmp" "$root\req\$id.req.json" -Force
  $t0 = NowIso; $rf = "$root\resp\$id.resp.json"
  for ($i = 0; $i -lt (($waitMs / 100) + 200) -and -not (Test-Path $rf); $i++) { Start-Sleep -Milliseconds 100 }
  $resp = if (Test-Path $rf) { Parse (Get-Content $rf -Raw) } else { $null }
  $txt = if (Test-Path $of) { (Get-Content $of -Raw) } else { '' }
  Copy-Item $of "$OutDir\raw\$id.out.txt" -ErrorAction SilentlyContinue; if ($resp) { Copy-Item $rf "$OutDir\raw\$id.resp.json" -ErrorAction SilentlyContinue }
  return [pscustomobject]@{ Id = $id; Resp = $resp; LaunchOk = [bool]($resp -and $resp.ok); Exit = $(if ($resp) { $resp.exitCode } else { $null }); ChildPid = $(if ($resp) { $resp.childPid } else { $null }); Session = $(if ($resp) { $resp.childSession } else { $null }); Raw = $txt; J = (Parse $txt); Start = $(if ($resp) { $resp.startedUtc } else { $t0 }); End = $(if ($resp) { $resp.endedUtc } else { NowIso }); Cmd = $cmd }
}
function PlainRun($tag, $exe, $argStr) {
  $script:seq++; $id = ('{0:D3}-{1}' -f $script:seq, $tag); $t0 = NowIso
  $txt = (& cmd.exe /c "$exe $argStr 2>&1" | Out-String); $ec = $LASTEXITCODE; $t1 = NowIso
  $txt | Out-File "$OutDir\raw\$id.out.txt" -Encoding utf8
  return [pscustomobject]@{ Id = $id; Resp = $null; LaunchOk = $true; Exit = $ec; ChildPid = $null; Session = $null; Raw = $txt; J = (Parse $txt); Start = $t0; End = $t1; Cmd = "cmd /c $exe $argStr" }
}
function Attempt($mode, $tag, $caps, $exe, $h, $p, $srv, $timeout = 4000) {
  $before = Accepts $srv
  $argStr = "net connect --host $h --port $p --timeout-ms $timeout"
  $r = if ($mode -eq 'AC') { AcRun $tag $caps $exe $argStr } else { PlainRun $tag $exe $argStr }
  $after = Accepts $srv; $j = $r.J
  $o = [pscustomobject][ordered]@{ label = $tag; mode = $mode; caps = ($caps -join ','); exe = $exe; host = $h; port = $p; startUtc = $r.Start; endUtc = $r.End; launchOk = $r.LaunchOk; exitCode = $r.Exit; childPid = $r.ChildPid; childSession = $r.Session
    success = $(if ($j) { [bool]$j.success } else { $null }); win32 = $(if ($j) { $j.win32Error } else { $null }); errorName = $(if ($j) { $j.errorName } else { $null }); message = $(if ($j) { $j.message } else { $null }); elapsedMs = $(if ($j) { $j.elapsedMs } else { $null })
    serverAcceptsDelta = $(if ($srv) { $after - $before } else { $null }); raw = ($r.Raw -replace '\s+', ' ').Trim() }
  [void]$Ev.Add($o); return $o
}
function Judge($expect, $a) { if ($null -eq $a.success) { return 'FAIL' }; if ($expect -eq '?') { return 'INFO' }; if ((($expect -eq 'allow') -eq [bool]$a.success)) { return 'PASS' } else { return 'FAIL' } }
function ToDate($s) { try { return [DateTime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { return $null } }
function Cause($a) {
  if ($a.success) { return '' }
  if ($null -eq $a.success) { return 'harness: no probe output' }
  $s = ToDate $a.startUtc; $e = ToDate $a.endUtc
  $m = @($script:Drops | Where-Object { ($_.remotePort -eq [string]$a.port -or $_.localPort -eq [string]$a.port) -and ( -not $s -or -not (ToDate $_.ts) -or ((ToDate $_.ts) -ge $s.AddSeconds(-1) -and (ToDate $_.ts) -le $e.AddSeconds(1)) ) })
  if ($m.Count -gt 0) { $f = $m[0]; return "WFP CLASSIFY_DROP topFilterId=$($f.filterId) layerId=$($f.layerId) origin=$($f.origin) allFilterIds=[$(($f.fids | ForEach-Object { "$_ " + ($script:FMap[$_] -replace ' key=.*action=', ' action=') }) -join '; ')]" }
  return 'no CLASSIFY_DROP in capture window (cause not attributed)'
}
function Obs($a) { "obs=$(if ($null -eq $a.success) { 'NO-OUTPUT' } elseif ($a.success) { 'CONNECTED' } else { 'FAILED' }) win32=$($a.win32) name=$($a.errorName) ms=$($a.elapsedMs) srvAcceptDelta=$($a.serverAcceptsDelta)" }

function RunTO($exe, $argList, $ms) {
  $of = "$root\rt-$([guid]::NewGuid().ToString('N')).txt"; $ef = "$of.err"
  $p = Start-Process $exe -ArgumentList $argList -PassThru -WindowStyle Hidden -RedirectStandardOutput $of -RedirectStandardError $ef; $null = $p.Handle
  $done = $p.WaitForExit($ms); $ec = if ($done) { $p.ExitCode } else { -999 }
  $t = ((Get-Content $of -Raw -ErrorAction SilentlyContinue) + ' ' + (Get-Content $ef -Raw -ErrorAction SilentlyContinue))
  return @{ exit = $ec; timedOut = (-not $done); out = $t }
}
function CapStart($name) {
  $cab = "$root\cap-$name.cab"; $rr = RunTO 'netsh.exe' "wfp capture start file=`"$cab`"" 90000; $o = $rr.out; $ok = ($rr.exit -eq 0 -and -not $rr.timedOut)
  if ($ok) { $script:capActive = $true }; Say "capture-start-$name" $(if ($ok) { 'INFO' } else { 'FAIL' }) (($o -replace '\s+', ' ').Trim()); return @{ cab = $cab; ok = $ok; name = $name }
}
function CapStop($c) {
  if (-not $c.ok) { return }
  $rr = RunTO 'netsh.exe' 'wfp capture stop' 240000; $o = $rr.out; $script:capActive = $false
  Say "capture-stop-$($c.name)" $(if ($rr.exit -eq 0 -and -not $rr.timedOut) { 'INFO' } else { 'FAIL' }) (($o -replace '\s+', ' ').Trim())
  $ex = "$root\cap-$($c.name)"; New-Item -ItemType Directory -Force $ex | Out-Null
  & tar.exe -xf $c.cab -C $ex 2>&1 | Out-Null
  if ((Get-Item $c.cab -ErrorAction SilentlyContinue).Length -lt 6MB) { Copy-Item $c.cab "$OutDir\raw\cap-$($c.name).cab" -ErrorAction SilentlyContinue }
  $xml = Get-ChildItem $ex -Filter *.xml -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
  $drops = @()
  if ($xml) {
    $set = New-Object Xml.XmlReaderSettings; $set.DtdProcessing = 'Ignore'; $xr = [Xml.XmlReader]::Create($xml.FullName, $set); [void]$xr.MoveToContent()
    while (-not $xr.EOF) {
      if ($xr.NodeType -eq [Xml.XmlNodeType]::Element -and $xr.LocalName -eq 'netEvent') {
        $el = [Xml.Linq.XElement][Xml.Linq.XNode]::ReadFrom($xr)
        if ($el.ToString() -match 'CLASSIFY_DROP') {
          $leaf = @{}; foreach ($d in $el.Descendants()) { if (-not $d.HasElements) { $leaf[$d.Name.LocalName] = $d.Value.Trim() } }
          $drops += [pscustomobject]@{ ts = $leaf['timeStamp']; filterId = $leaf['filterId']; layerId = $leaf['layerId']; remotePort = $leaf['remotePort']; localPort = $leaf['localPort']; origin = $leaf['filterOrigin']; pkg = $leaf['packageSid']; fids = @($el.Descendants() | Where-Object { $_.Name.LocalName -eq 'filterId' } | ForEach-Object { $_.Value.Trim() } | Sort-Object -Unique); flat = (($leaf.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' ') }
        }
      } else { [void]$xr.Read() }
    }
    $xr.Close()
  }
  # map filter ids -> names via an independent engine dump
  $fx = "$root\filters-$($c.name).xml"; [void](RunTO 'netsh.exe' "wfp show filters file=`"$fx`"" 120000)
  $ids = @($drops | ForEach-Object { $_.fids } | Where-Object { $_ } | Sort-Object -Unique)
  if ($ids.Count -gt 0 -and (Test-Path $fx)) {
    $set = New-Object Xml.XmlReaderSettings; $set.DtdProcessing = 'Ignore'; $xr = [Xml.XmlReader]::Create($fx, $set); [void]$xr.MoveToContent()
    while (-not $xr.EOF) {
      if ($xr.NodeType -eq [Xml.XmlNodeType]::Element -and $xr.LocalName -eq 'item') {
        $el = [Xml.Linq.XElement][Xml.Linq.XNode]::ReadFrom($xr)
        $fid = $el.Elements() | Where-Object { $_.Name.LocalName -eq 'filterId' } | Select-Object -First 1
        if ($fid -and ($ids -contains $fid.Value.Trim())) {
          $nm = ($el.Descendants() | Where-Object { $_.Name.LocalName -eq 'name' } | Select-Object -First 1).Value
          $lk = ($el.Elements() | Where-Object { $_.Name.LocalName -eq 'layerKey' } | Select-Object -First 1).Value
          $ac = ($el.Descendants() | Where-Object { $_.Name.LocalName -eq 'type' -and $_.Value -like 'FWP_ACTION*' } | Select-Object -First 1).Value
          $fk = ($el.Elements() | Where-Object { $_.Name.LocalName -eq 'filterKey' } | Select-Object -First 1).Value
          $script:FMap[$fid.Value.Trim()] = "name=$nm key=$fk layerKey=$lk action=$ac"
        }
      } else { [void]$xr.Read() }
    }
    $xr.Close()
  }
  $script:Drops += $drops
  $lines = @("capture $($c.name): CLASSIFY_DROP events = $($drops.Count); distinct filter ids = $($ids -join ',')"); foreach ($i in $ids) { $lines += "filter $i -> $($script:FMap[$i])" }; $lines += ''; $lines += ($drops | ForEach-Object { $_.flat })
  $lines | Out-File "$OutDir\raw\cap-$($c.name)-drops.txt" -Encoding utf8
  Say "capture-parse-$($c.name)" 'INFO' "drops=$($drops.Count) distinctFilterIds=$($ids -join ',')"
}

try {
  # ------------------------------------------------------------------ environment + baseline
  $os = Get-CimInstance Win32_OperatingSystem
  Say 'env' 'INFO' "os=$($os.Caption) build=$($os.BuildNumber) user=$($myUser.Name) sid=$mySid elevated=$((New-Object Security.Principal.WindowsPrincipal($myUser)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) orchestratorSession=$((Get-Process -Id $PID).SessionId) explorerSession=$exSess"
  $base = Snapshot
  Say 'baseline' 'INFO' "filters_ours=$($base.ours) wfpEtwSessions=$($base.wfpEtw) fwRules=$($base.fwRules) loopbackExempt=[$($base.loopback)]"
  if ($base.ours -ne 0) { Say 'baseline-clean' 'FAIL' "unexpected pre-existing AppPermit WFP objects: $($base.state)" ; throw 'baseline not clean' }

  # ------------------------------------------------------------------ layout, profile, grants
  foreach ($d in "$root\bin", "$root\req", "$root\resp", "$root\out", "$root\srv", "$root\scripts", "$wroot\blocked", "$wroot\allowed") { New-Item -ItemType Directory -Force $d | Out-Null }
  foreach ($n in 'ProbeApp', 'NetServer', 'TokenDump') { Copy-Item "$Pub\$n\$n.exe" "$root\bin\$n.exe" -Force }
  Copy-Item "$root\bin\ProbeApp.exe" "$wroot\blocked\ProbeApp.exe" -Force; Copy-Item "$root\bin\ProbeApp.exe" "$wroot\allowed\ProbeApp.exe" -Force
  Copy-Item "$PSScriptRoot\lt-launcher.ps1", "$PSScriptRoot\lt-start.ps1" "$root\scripts" -Force
  [void][LtProf]::DeleteAppContainerProfile($acName)
  $sidp = [IntPtr]::Zero; $hr = [LtProf]::CreateAppContainerProfile($acName, $acName, 'AppPermit launcher TCP research', [IntPtr]::Zero, 0, [ref]$sidp)
  if ($hr -ne 0) { [void][LtProf]::DeriveAppContainerSidFromAppContainerName($acName, [ref]$sidp) }
  $s = ''; [void][LtProf]::ConvertSidToStringSid($sidp, [ref]$s); $acSid = $s
  Say 'container-profile' 'INFO' "name=$acName sid=$acSid createHr=0x$('{0:X}' -f $hr)"
  icacls $root /grant "*${acSid}:(OI)(CI)RX" | Out-Null; icacls $wroot /grant "*${acSid}:(OI)(CI)RX" | Out-Null; icacls "$root\out" /grant "*${acSid}:(OI)(CI)M" | Out-Null

  # ------------------------------------------------------------------ L: start launcher in the user session
  @{ Session = $exSess; Launcher = "$root\scripts\lt-launcher.ps1"; Root = $root; Result = "$root\start.result" } | ConvertTo-Json | Out-File "$root\start-args.json" -Encoding ascii
  & schtasks.exe /create /tn $taskName /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $root\scripts\lt-start.ps1 -ArgsFile $root\start-args.json" /sc once /st 00:00 /ru SYSTEM /f 2>&1 | Out-Null
  & schtasks.exe /run /tn $taskName 2>&1 | Out-Null
  for ($i = 0; $i -lt 300 -and -not (Test-Path "$root\launcher.started"); $i++) { Start-Sleep -Milliseconds 100 }
  $st = if (Test-Path "$root\start.result") { (Get-Content "$root\start.result" -Raw).Trim() } else { 'no start.result' }
  $ls = if (Test-Path "$root\launcher.started") { (Get-Content "$root\launcher.started" -Raw).Trim() } else { '' }
  Say 'L0 launcher-start' $(if ($ls) { 'PASS' } else { 'FAIL' }) "sysTask=[$st] launcher=[$ls]"
  if (-not $ls) { throw 'launcher did not start' }
  $launcherPid = [int]([regex]::Match($ls, 'pid=(\d+)').Groups[1].Value)
  $own = (Get-CimInstance Win32_Process -Filter "ProcessId=$launcherPid" | Invoke-CimMethod -MethodName GetOwner)
  $lsess = (Get-Process -Id $launcherPid).SessionId
  Say 'L1 launcher-runs-as-interactive-user' $(if (("$($own.Domain)\$($own.User)" -ne 'NT AUTHORITY\SYSTEM') -and $lsess -eq $exSess) { 'PASS' } else { 'FAIL' }) "owner=$($own.Domain)\$($own.User) session=$lsess explorerSession=$exSess (launcher was started by a SYSTEM task)"

  # ------------------------------------------------------------------ D: how can a program be started inside the container? (variants; evidence for the launcher design)
  foreach ($v in @(@('cmd-builtin', 'cmd', 'C:\Windows\System32\cmd.exe', '/c ver'), @('cmd-whoami', 'cmd', 'C:\Windows\System32\whoami.exe', '/all'), @('cmd-tokendump', 'cmd', "$root\bin\TokenDump.exe", ''), @('direct-whoami', 'direct', 'C:\Windows\System32\whoami.exe', '/user'), @('direct-tokendump', 'direct', "$root\bin\TokenDump.exe", ''), @('detached-tokendump', 'detached', "$root\bin\TokenDump.exe", ''))) {
    $d = AcRun "diag-$($v[0])" @() $v[2] $v[3] 20000 $v[1]
    Say "D $($v[0])" 'INFO' "via=$($v[1]) launch=[$($d.Resp.raw)] exit=$($d.Exit) out=[$((($d.Raw -replace '\s+', ' ').Trim()) | ForEach-Object { if ($_.Length -gt 160) { $_.Substring(0, 160) } else { $_ } })]"
  }
  Say 'D acl' 'INFO' ((icacls "$root\bin\TokenDump.exe" | Out-String) -replace '\s+', ' ')

  # ------------------------------------------------------------------ L2-L6 token inspection from inside the container
  $t0 = AcRun 'token-nocap' @() "$root\bin\TokenDump.exe" ''
  $t1 = AcRun 'token-inet' @($INET) "$root\bin\TokenDump.exe" ''
  $t2 = AcRun 'token-inet-priv' @($INET, $PRIV) "$root\bin\TokenDump.exe" ''
  $tc = PlainRun 'token-control-plain' "$root\bin\TokenDump.exe" ''
  foreach ($t in @($t0, $t1, $t2, $tc)) { }
  Say 'L2 launcher-creates-AppContainer-process' $(if ($t0.LaunchOk -and $t0.J -and $t0.J.ok) { 'PASS' } else { 'FAIL' }) "launchRaw=[$($t0.Resp.raw)] childPid=$($t0.ChildPid) exit=$($t0.Exit)"
  $j = $t0.J
  Say 'L3 token-is-AppContainer-with-our-SID' $(if ($j -and $j.isAppContainer -eq 1 -and $j.appContainerSid -eq $acSid) { 'PASS' } else { 'FAIL' }) "isAppContainer=$($j.isAppContainer) appContainerSid=$($j.appContainerSid) expected=$acSid appContainerNumber=$($j.appContainerNumber) integrity=$($j.integritySid) tokenType=$($j.tokenType) elevated=$($j.elevated)"
  $c0 = @($t0.J.capabilities | ForEach-Object { $_.sid }); $c1 = @($t1.J.capabilities | ForEach-Object { $_.sid }); $c2 = @($t2.J.capabilities | ForEach-Object { $_.sid })
  Say 'L4 token-capabilities-match-request' $(if ($c0.Count -eq 0 -and ($c1 -contains $INET) -and ($c2 -contains $INET) -and ($c2 -contains $PRIV)) { 'PASS' } else { 'FAIL' }) "none=[$($c0 -join ',')] inet=[$($c1 -join ',')] inet+priv=[$($c2 -join ',')]"
  Say 'L5 interactive-user-context' $(if ($j -and $j.userSid -eq $mySid -and $j.userSid -ne 'S-1-5-18' -and $j.tokenSessionId -eq $exSess -and $t0.Session -eq $exSess) { 'PASS' } else { 'FAIL' }) "childUserSid=$($j.userSid) expected=$mySid userName=$($j.userName) tokenSession=$($j.tokenSessionId) processSession=$($j.processSessionId) launcherReportedChildSession=$($t0.Session) explorerSession=$exSess userInteractive=$($j.userInteractive) launcherInteractive=$($t0.Resp.launcherInteractive)"
  Say 'L6 parent-chain' $(if ($j -and $j.parentPid -eq $launcherPid -and $j.pid -eq $t0.ChildPid) { 'PASS' } else { 'FAIL' }) "tokenDump.parentPid=$($j.parentPid) launcherPid=$launcherPid tokenDump.pid=$($j.pid) launcherReportedChildPid=$($t0.ChildPid) (direct launch, no cmd.exe in between)"
  Say 'L7 control-plain-process-token' 'INFO' "isAppContainer=$($tc.J.isAppContainer) integrity=$($tc.J.integritySid) elevated=$($tc.J.elevated) session=$($tc.J.tokenSessionId) user=$($tc.J.userName)"
  Say 'L8 AC-group-attributes' 'INFO' (($t1.J.groups | ForEach-Object { "$($_.sid):$($_.attrs)" }) -join ' ')

  # ------------------------------------------------------------------ servers (independent observer)
  $servers.s4 = StartServer 's4' '127.0.0.1'; $servers.s6 = StartServer 's6' '::1'; $servers.sA = StartServer 'sA' '0.0.0.0'; $servers.sB = StartServer 'sB' '0.0.0.0'
  $ip4 = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | Select-Object -First 1).IPAddress
  $ip6 = (Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(fe80|::1)' } | Select-Object -First 1).IPAddress
  $servers.s6o = $null; if ($ip6) { $servers.s6o = StartServer 's6o' '::' }
  Say 'servers' 'INFO' ("s4=127.0.0.1:$($servers.s4.port) s6=[::1]:$($servers.s6.port) sA=0.0.0.0:$($servers.sA.port) sB=0.0.0.0:$($servers.sB.port) own4=$ip4 own6=$ip6 s6o=$(if ($servers.s6o) { $servers.s6o.port })")
  $targets = @(
    @{ n = 'loopback-v4'; h = '127.0.0.1'; p = $servers.s4.port; srv = $servers.s4; kind = 'loop' },
    @{ n = 'loopback-v6'; h = '::1'; p = $servers.s6.port; srv = $servers.s6; kind = 'loop' },
    @{ n = 'own-ip-v4'; h = $ip4; p = $servers.sA.port; srv = $servers.sA; kind = 'loop' },
    @{ n = 'external-v4'; h = '1.1.1.1'; p = 443; srv = $null; kind = 'ext' },
    @{ n = 'external-v6'; h = '2606:4700:4700::1111'; p = 443; srv = $null; kind = 'ext' })
  if ($servers.s6o) { $targets += @{ n = 'own-ip-v6'; h = $ip6; p = $servers.s6o.port; srv = $servers.s6o; kind = 'loop' } }
  $targets = @($targets | Where-Object { $_.h -and $_.p })

  # ------------------------------------------------------------------ TCP control (outside AppContainer): is the target reachable at all?
  $ctl = @{}
  foreach ($t in $targets) { $a = Attempt 'PLAIN' "ctl-$($t.n)" @() "$root\bin\ProbeApp.exe" $t.h $t.p $t.srv; $ctl[$t.n] = $a; Say "T0 control-outside-AC $($t.n)" $(if ($a.success) { 'PASS' } else { 'INFO' }) "$(Obs $a) target=$($t.h):$($t.p)$(if (-not $a.success) { ' (target unreachable even without AppContainer -> AC results for it are not meaningful)' })" }

  # ------------------------------------------------------------------ TCP matrix inside AppContainer
  $capSets = @( @{ n = 'nocap'; c = @() }, @{ n = 'internetClient'; c = @($INET) }, @{ n = 'privateNetwork'; c = @($PRIV) }, @{ n = 'inet+private'; c = @($INET, $PRIV) } )
  $cap1 = CapStart 'matrix'
  $rows = @()
  foreach ($cs in $capSets) { foreach ($t in $targets) {
    $a = Attempt 'AC' "ac-$($cs.n)-$($t.n)" $cs.c "$root\bin\ProbeApp.exe" $t.h $t.p $t.srv
    $exp = '?'
    if ($cs.n -eq 'nocap') { $exp = 'block' }
    elseif ($t.kind -eq 'loop') { $exp = $(if ($cs.n -eq 'privateNetwork' -or $cs.n -eq 'inet+private') { '?' } else { 'block' }) }   # loopback/local isolation expected; private-network cap on local addresses undocumented -> INFO
    elseif ($t.kind -eq 'ext') { $exp = $(if ($cs.n -eq 'internetClient' -or $cs.n -eq 'inet+private') { 'allow' } else { 'block' }) }
    $rows += [pscustomobject]@{ cs = $cs.n; t = $t; a = $a; exp = $exp }
  } }
  Start-Sleep -Milliseconds 800; CapStop $cap1
  foreach ($r in $rows) {
    $a = $r.a; $reach = $ctl[$r.t.n].success
    $st = Judge $r.exp $a
    if ($r.exp -eq 'allow' -and -not $reach) { $st = 'NOT TESTED' }
    Say "T1 AC[$($r.cs)] -> $($r.t.n)" $st "expected=$($r.exp) $(Obs $a) target=$($r.t.h):$($r.t.p) cause=[$(Cause $a)] reachableOutsideAC=$reach"
  }
  Say 'T1b loopback-exemption' 'NOT TESTED' 'by design: CheckNetIsolation LoopbackExempt is a persistent system-wide change (task rule 4); not applied'

  # ------------------------------------------------------------------ WFP: block/allow with AppPermit hold-block (dynamic session, 1 filter on the blocked exe copy)
  $blockedExe = "$wroot\blocked\ProbeApp.exe"; $allowedExe = "$wroot\allowed\ProbeApp.exe"; $CAPS = @($INET, $PRIV)
  function StartHolder($tag, $exe, $port) {
    $out = "$root\hx-$tag.out"; $err = "$root\hx-$tag.err"
    $hp = Start-Process $MgWfp -ArgumentList 'hold-block', "`"$exe`"", "$port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err
    $rd = ''; for ($i = 0; $i -lt 300; $i++) { Start-Sleep -Milliseconds 100; if (Test-Path $out) { $rd = (Get-Content $out -Raw -ErrorAction SilentlyContinue); if ($rd -match 'READY') { break } } }
    $script:holder = $hp; return @{ p = $hp; ready = ($rd -match 'READY'); text = (($rd -replace '\s+', ' ').Trim()) }
  }
  function StopHolder($h) { try { $h.p.Kill() } catch {}; $h.p.WaitForExit(10000) | Out-Null; for ($i = 0; $i -lt 30; $i++) { if ((GetState).ours -eq 0) { return $true }; Start-Sleep -Milliseconds 500 }; return $false }
  function XDump($name) {
    $fx = "$root\xf-$name.xml"; [void](RunTO 'netsh.exe' "wfp show filters file=`"$fx`"" 120000)
    $o = @(); if (Test-Path $fx) {
      $set = New-Object Xml.XmlReaderSettings; $set.DtdProcessing = 'Ignore'; $xr = [Xml.XmlReader]::Create($fx, $set); [void]$xr.MoveToContent()
      while (-not $xr.EOF) { if ($xr.NodeType -eq [Xml.XmlNodeType]::Element -and $xr.LocalName -eq 'item') { $el = [Xml.Linq.XElement][Xml.Linq.XNode]::ReadFrom($xr); $t = $el.ToString(); if ($t -match 'b1a3c0de-3300-4330-9a33-0000000330a1' -or ($t -match 'Default Outbound' -and $t -match 'ALE_AUTH_CONNECT_V4')) { $o += $t } } else { [void]$xr.Read() } }
      $xr.Close() }
    $sx = "$root\xs-$name.xml"; [void](RunTO 'netsh.exe' "wfp show state file=`"$sx`"" 180000)
    if (Test-Path $sx) {
      $set = New-Object Xml.XmlReaderSettings; $set.DtdProcessing = 'Ignore'; $set.ConformanceLevel = 'Fragment'; $xr = [Xml.XmlReader]::Create($sx, $set); [void]$xr.MoveToContent(); $o += '--- sublayers (name weight key) ---'
      try { while (-not $xr.EOF) { if ($xr.NodeType -eq [Xml.XmlNodeType]::Element -and $xr.LocalName -eq 'item') { $el = [Xml.Linq.XElement][Xml.Linq.XNode]::ReadFrom($xr); if ($el.Elements() | Where-Object { $_.Name.LocalName -eq 'subLayerKey' }) { $nm = ($el.Descendants() | Where-Object { $_.Name.LocalName -eq 'name' } | Select-Object -First 1).Value; $w = ($el.Elements() | Where-Object { $_.Name.LocalName -eq 'weight' } | Select-Object -First 1).Value; $k = ($el.Elements() | Where-Object { $_.Name.LocalName -eq 'subLayerKey' } | Select-Object -First 1).Value; $o += "$nm | weight=$w | $k" } } else { [void]$xr.Read() } } } catch { $o += "state parse stopped: $($_.Exception.Message)" }
      $xr.Close() }
    $o | Out-File "$OutDir\raw\x-dump-$name.txt" -Encoding utf8
  }
  function WfpCycle($tag, $h, $port, $h2, $port2, $srv, $srv2) {
    $b0 = Attempt 'AC' "$tag-pre-blockedcopy" $CAPS $blockedExe $h $port $srv
    $b1 = Attempt 'AC' "$tag-pre-allowedcopy" $CAPS $allowedExe $h $port $srv
    $b2 = Attempt 'AC' "$tag-pre-blockedcopy-otherport" $CAPS $blockedExe $h2 $port2 $srv2
    if (-not ($b0.success -and $b1.success -and $b2.success)) { Say "W0 $tag baseline" 'NOT TESTED' "AC cannot reach target(s) before any rule: $(Obs $b0) / $(Obs $b1) / $(Obs $b2) -> WFP cycle skipped"; return }
    Say "W0 $tag baseline (no AppPermit rule)" 'PASS' "blockedcopy AC ok; allowedcopy AC ok; other port ok; target=${h}:$port other=${h2}:$port2"
    $out = "$root\holder-$tag.out"; $err = "$root\holder-$tag.err"
    $script:holder = Start-Process $MgWfp -ArgumentList 'hold-block-addr', "`"$blockedExe`"", "$h", "$port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err
    $ready = ''; for ($i = 0; $i -lt 300; $i++) { Start-Sleep -Milliseconds 100; if (Test-Path $out) { $ready = (Get-Content $out -Raw -ErrorAction SilentlyContinue); if ($ready -match 'READY') { break } } }
    $fid = [regex]::Match($ready, '(?<![a-z])id=(\d+)').Groups[1].Value
    Say "W1 $tag AppPermit rule installed" $(if ($ready -match 'READY') { 'PASS' } else { 'FAIL' }) "holderPid=$($script:holder.Id) out=[$(($ready -replace '\s+', ' ').Trim())] stderr=[$((Get-Content $err -Raw -ErrorAction SilentlyContinue) -replace '\s+',' ')]"
    if ($ready -notmatch 'READY') { return }
    $stm = GetState; Say "W2 $tag independent state with rule" $(if ($stm.ours -eq 1) { 'PASS' } else { 'FAIL' }) $stm.text
    XDump "cycle-$tag"
    $cap = CapStart "wfp-$tag"
    $x = @{}
    $x.bAC = Attempt 'AC' "$tag-rule-blockedcopy-AC" $CAPS $blockedExe $h $port $srv
    $x.aAC = Attempt 'AC' "$tag-rule-allowedcopy-AC" $CAPS $allowedExe $h $port $srv
    $x.bOP = Attempt 'AC' "$tag-rule-blockedcopy-AC-otherport" $CAPS $blockedExe $h2 $port2 $srv2
    $x.bPL = Attempt 'PLAIN' "$tag-rule-blockedcopy-PLAIN" @() $blockedExe $h $port $srv
    $x.aPL = Attempt 'PLAIN' "$tag-rule-allowedcopy-PLAIN" @() $allowedExe $h $port $srv
    $x.bPO = Attempt 'PLAIN' "$tag-rule-blockedcopy-PLAIN-otherport" @() $blockedExe $h2 $port2 $srv2
    Start-Sleep -Milliseconds 800; CapStop $cap
    $own = ''
    foreach ($k in 'bAC', 'bPL') { $c = Cause $x[$k]; $own += "$k=[$c] " }
    Say "W3 $tag BLOCK: blocked exe in AC" $(if ($x.bAC.success -eq $false) { 'PASS' } else { 'FAIL' }) "$(Obs $x.bAC) cause=[$(Cause $x.bAC)] ourFilterId=$fid"
    $attr = ($script:FMap[$fid]); $hit = @($script:Drops | Where-Object { ($_.fids -contains $fid) -and ($_.remotePort -eq [string]$port -or $_.localPort -eq [string]$port) }).Count
    Say "W4 $tag attribution: drop carries OUR filter id" $(if ($hit -ge 1) { 'PASS' } else { 'FAIL' }) "drops with our filterId=$fid on port ${port}: $hit (carrying a package SID: $(@($script:Drops | Where-Object { ($_.fids -contains $fid) -and $_.pkg }).Count)); engine dump says: [$attr]"
    Say "W5 $tag BLOCK: blocked exe outside AC" $(if ($x.bPL.success -eq $false) { 'PASS' } else { 'FAIL' }) "$(Obs $x.bPL) cause=[$(Cause $x.bPL)]"
    Say "W6 $tag ALLOW: other exe in AC unaffected (no leakage)" $(if ($x.aAC.success -eq $true) { 'PASS' } else { 'FAIL' }) "$(Obs $x.aAC)"
    Say "W7 $tag ALLOW: other exe outside AC unaffected" $(if ($x.aPL.success -eq $true) { 'PASS' } else { 'FAIL' }) "$(Obs $x.aPL)"
    Say "W8 $tag ALLOW: blocked exe on another port in AC (port scoping)" $(if ($x.bOP.success -eq $true) { 'PASS' } else { 'FAIL' }) "$(Obs $x.bOP)"
    Say "W9 $tag ALLOW: blocked exe on another port outside AC" $(if ($x.bPO.success -eq $true) { 'PASS' } else { 'FAIL' }) "$(Obs $x.bPO)"
    try { $script:holder.Kill() } catch {}; $script:holder.WaitForExit(10000) | Out-Null
    $cl = $false; for ($i = 0; $i -lt 30; $i++) { $stz = GetState; if ($stz.ours -eq 0) { $cl = $true; break }; Start-Sleep -Milliseconds 500 }
    Say "W10 $tag rule removed after holder killed (independent state)" $(if ($cl) { 'PASS' } else { 'FAIL' }) $stz.text
    $af = Attempt 'AC' "$tag-after-blockedcopy" $CAPS $blockedExe $h $port $srv
    Say "W11 $tag blocked exe connects again after rule removal" $(if ($af.success -eq $true) { 'PASS' } else { 'FAIL' }) (Obs $af)
  }
  WfpCycle 'ext' '1.1.1.1' 443 '1.1.1.1' 80 $null $null
  if ($ip4) { WfpCycle 'own4' $ip4 $servers.sA.port $ip4 $servers.sB.port $servers.sA $servers.sB }

  # ------------------------------------------------------------------ X: why does/doesn't the AppPermit hold-block rule bite? (non-AC controls, different targets) + filter/sublayer dumps
  $first = $true
  foreach ($x in @(@('ext80', '1.1.1.1', 80, $null), @('own4', $ip4, $servers.sA.port, $servers.sA), @('lo4', '127.0.0.1', $servers.s4.port, $servers.s4))) {
    if (-not $x[1]) { continue }
    $hh = StartHolder $x[0] $blockedExe $x[2]
    Say "X $($x[0]) rule installed" $(if ($hh.ready) { 'INFO' } else { 'FAIL' }) $hh.text
    if (-not $hh.ready) { continue }
    if ($first) { XDump $x[0]; $first = $false; Say 'X dump' 'INFO' 'our filter XML + Default Outbound permit + sublayer weights -> raw/x-dump-*.txt' }
    $xb = Attempt 'PLAIN' "x-$($x[0])-blocked-PLAIN" @() $blockedExe $x[1] $x[2] $x[3]
    $xa = Attempt 'PLAIN' "x-$($x[0])-allowed-PLAIN" @() $allowedExe $x[1] $x[2] $x[3]
    Say "X $($x[0]) blocked exe (non-AC) with rule" 'INFO' "$(Obs $xb) target=$($x[1]):$($x[2])"
    Say "X $($x[0]) other exe (non-AC) with rule" 'INFO' "$(Obs $xa)"
    [void](StopHolder $hh)
  }
  Say 'W12 IPv6 block' 'NOT TESTED' 'MgWfp hold-block installs the ALE_AUTH_CONNECT_V4 layer only; no V6 filter exists in the tool (not modified: task rule 2)'
  Say 'W13 explicit PERMIT-action filter' 'NOT TESTED' 'AppPermit POC creates BLOCK filters only; "allow" is measured as the absence of a matching block'
}
catch { Say 'EXCEPTION' 'FAIL' ($_.Exception.Message + ' @ ' + $_.InvocationInfo.ScriptLineNumber) }
finally {
  # ------------------------------------------------------------------ cleanup + stability checks
  try { if ($script:holder -and -not $script:holder.HasExited) { $script:holder.Kill() } } catch {}
  if ($script:capActive) { [void](RunTO 'netsh.exe' 'wfp capture stop' 240000); Say 'cleanup-capture' 'INFO' 'capture was still active -> stopped' }
  New-Item -ItemType File -Force "$root\stop" | Out-Null
  for ($i = 0; $i -lt 100 -and -not (Test-Path "$root\launcher.stopped"); $i++) { Start-Sleep -Milliseconds 100 }
  $lstop = Test-Path "$root\launcher.stopped"
  if ($launcherPid -gt 0) { Start-Sleep -Milliseconds 500; if (Get-Process -Id $launcherPid -ErrorAction SilentlyContinue) { Stop-Process -Id $launcherPid -Force -ErrorAction SilentlyContinue } }
  foreach ($k in @($servers.Keys)) { if ($servers[$k]) { $servers[$k].p.Kill() 2>$null } }
  Get-Process ProbeApp, NetServer, TokenDump, MgWfp -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$root*" -or $_.Path -like "$wroot*" -or $_.Name -eq 'MgWfp' } | Stop-Process -Force -ErrorAction SilentlyContinue
  Copy-Item "$root\srv\*.log" "$OutDir\raw\" -ErrorAction SilentlyContinue
  $Ev | ConvertTo-Json -Depth 5 | Out-File "$OutDir\attempts.json" -Encoding utf8
  & schtasks.exe /delete /tn $taskName /f 2>&1 | Out-Null
  [void][LtProf]::DeleteAppContainerProfile($acName)
  Remove-Item $root, $wroot -Recurse -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 2
  $after = Snapshot
  $mapKey = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\$acSid"
  Say 'S1 launcher-stopped-cleanly' $(if ($lstop) { 'PASS' } else { 'FAIL' }) "launcher.stopped marker=$lstop"
  Say 'S2 AppPermit WFP objects' $(if ($after.ours -eq 0) { 'PASS' } else { 'FAIL' }) $after.state
  Say 'S3 no WFP capture ETW session left' $(if ($after.wfpEtw -eq $base.wfpEtw) { 'PASS' } else { 'FAIL' }) "before=$($base.wfpEtw) after=$($after.wfpEtw)"
  Say 'S4 loopback exemptions unchanged' $(if ($after.loopback -eq $base.loopback) { 'PASS' } else { 'FAIL' }) "unchanged=$($after.loopback -eq $base.loopback)"
  Say 'S5 firewall rule count unchanged' $(if ($after.fwRules -eq $base.fwRules) { 'PASS' } else { 'FAIL' }) "before=$($base.fwRules) after=$($after.fwRules)"
  Say 'S6 scheduled task removed' $(if (-not (& schtasks.exe /query /tn $taskName 2>$null)) { 'PASS' } else { 'FAIL' }) $taskName
  Say 'S7 AppContainer profile removed' $(if ($acSid -and -not (Test-Path $mapKey)) { 'PASS' } else { 'FAIL' }) "registry mapping present=$(Test-Path $mapKey)"
  Say 'S8 temp dirs removed' $(if (-not (Test-Path $root) -and -not (Test-Path $wroot)) { 'PASS' } else { 'FAIL' }) "root=$(Test-Path $root) wroot=$(Test-Path $wroot)"
  $left = @(Get-Process ProbeApp, NetServer, TokenDump, MgWfp -ErrorAction SilentlyContinue).Count
  Say 'S9 no leftover test processes' $(if ($left -eq 0) { 'PASS' } else { 'FAIL' }) "left=$left"
}

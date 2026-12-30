# Shared helpers for the cloud test rounds (tools/cloud/cloud-*.ps1). Dot-source after setting $root, $wroot, $OutDir, $MgWfp, $Pub.
# Research/test only. Nothing here changes global security policy.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force $OutDir, "$OutDir\raw" | Out-Null
$script:Report = Join-Path $OutDir 'report.txt'; '' | Out-File $script:Report -Encoding utf8
function Say($c, $s, $d) { $l = "cloud | $c | $s | $d"; Write-Host $l; Add-Content $script:Report $l -Encoding utf8 }
Add-Type -AssemblyName System.Xml.Linq
$script:Drops = @(); $script:FMap = @{}; $script:capActive = $false; $script:holder = $null; $script:servers = @{}
function NowIso { [DateTime]::UtcNow.ToString('o') }
function Parse($txt) { try { return ($txt | ConvertFrom-Json) } catch { return $null } }
function ToDate($s) { try { return [DateTime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { return $null } }
function GetState { $t = (& $MgWfp state 2>&1 | Out-String); $m = [regex]::Match($t, 'filters_ours=(\d+)'); return @{ text = ($t -replace '\s+', ' ').Trim(); ours = $(if ($m.Success) { [int]$m.Groups[1].Value } else { -1 }) } }
function Snapshot {
  $lb = (& CheckNetIsolation.exe LoopbackExempt -s 2>&1 | Out-String) -replace '\s+', ' '
  $et = @(logman query -ets 2>&1 | Select-String -Pattern 'wfp' -SimpleMatch).Count
  $fw = @(Get-NetFirewallRule -ErrorAction SilentlyContinue).Count
  $st = GetState
  return @{ loopback = $lb.Trim(); wfpEtw = $et; fwRules = $fw; ours = $st.ours; state = $st.text }
}
function FreePort { $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l.Start(); $p = $l.LocalEndpoint.Port; $l.Stop(); return $p }
function Accepts($s) { if (-not $s -or -not (Test-Path $s.log)) { return 0 }; $pat = if ($s.udp) { '"event":"udp"' } else { '"event":"accept"' }; @(Select-String -Path $s.log -Pattern $pat -SimpleMatch -ErrorAction SilentlyContinue).Count }
function StartServer($tag, $bind, [switch]$udp) {
  $rf = "$root\srv\$tag.ready"; $lf = "$root\srv\$tag.log"; $u = if ($udp) { ' --udp' } else { '' }
  $p = Start-Process "$root\bin\NetServer.exe" -ArgumentList "--log `"$lf`" --bind $bind --port 0 --ready-file `"$rf`" --duration-ms 1500000$u" -PassThru -WindowStyle Hidden
  for ($i = 0; $i -lt 100 -and -not (Test-Path $rf); $i++) { Start-Sleep -Milliseconds 100 }
  if (Test-Path $rf) { $o = @{ p = $p; port = [int]((Get-Content $rf -Raw).Trim()); log = $lf; bind = $bind; udp = [bool]$udp }; $script:servers[$tag] = $o; return $o }
  try { $p.Kill() } catch {}; return $null
}
$script:seq = 0
function Probe($tag, $exe, $argStr, $srv) {
  $script:seq++; $id = ('{0:D3}-{1}' -f $script:seq, $tag); $before = Accepts $srv; $t0 = NowIso
  $txt = (& cmd.exe /c "`"$exe`" $argStr 2>&1" | Out-String); $t1 = NowIso; $after = Accepts $srv
  $txt | Out-File "$OutDir\raw\$id.out.txt" -Encoding utf8; $j = Parse $txt
  return [pscustomobject]@{ id = $id; startUtc = $t0; endUtc = $t1; success = $(if ($j) { [bool]$j.success } else { $null }); win32 = $(if ($j) { $j.win32Error } else { $null }); errorName = $(if ($j) { $j.errorName } else { $null }); ms = $(if ($j) { $j.elapsedMs } else { $null }); srvDelta = $(if ($srv) { $after - $before } else { $null }); raw = ($txt -replace '\s+', ' ').Trim(); j = $j }
}
function TcpConn($tag, $exe, $h, $p, $srv, $ms = 3000) { Probe $tag $exe "net connect --host $h --port $p --timeout-ms $ms" $srv }
function UdpSend($tag, $exe, $h, $p, $srv, $ms = 2500) { Probe $tag $exe "net udp --host $h --port $p --timeout-ms $ms" $srv }
function Obs($a) { "obs=$(if ($null -eq $a.success) { 'NO-OUTPUT' } elseif ($a.success) { 'OK' } else { 'FAILED' }) win32=$($a.win32) name=$($a.errorName) ms=$($a.ms) serverSaw=$($a.srvDelta)" }
function Expect($id, $desc, $expectSuccess, $a) { $st = if ($null -eq $a.success) { 'FAIL' } elseif ([bool]$a.success -eq $expectSuccess) { 'PASS' } else { 'FAIL' }; Say "$id $desc" $st "expected=$(if ($expectSuccess) { 'connect' } else { 'blocked' }) $(Obs $a)" }
function Hold($layer, $addr, $port, $exe) {
  $out = "$root\h-$(Get-Random).out"; $err = "$out.err"
  $hp = Start-Process $MgWfp -ArgumentList 'hold-spec', "`"$exe`"", $layer, $addr, "$port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err
  $rd = ''; for ($i = 0; $i -lt 300; $i++) { Start-Sleep -Milliseconds 100; if (Test-Path $out) { $rd = (Get-Content $out -Raw -ErrorAction SilentlyContinue); if ($rd -match 'READY') { break } } }
  $script:holder = $hp; $fid = [regex]::Match($rd, '(?<![a-z])id=(\d+)').Groups[1].Value
  $ok = ($rd -match 'READY'); Say "hold $layer ${addr}:$port" $(if ($ok) { 'INFO' } else { 'FAIL' }) "$(($rd -replace '\s+', ' ').Trim()) $((Get-Content $err -Raw -ErrorAction SilentlyContinue) -replace '\s+', ' ')"
  return @{ p = $hp; ready = $ok; fid = $fid }
}
function Release($h) { try { $h.p.Kill() } catch {}; $h.p.WaitForExit(10000) | Out-Null; for ($i = 0; $i -lt 30; $i++) { if ((GetState).ours -eq 0) { return $true }; Start-Sleep -Milliseconds 500 }; return $false }
function Attribution($id, $fid, $port) {
  $hit = @($script:Drops | Where-Object { ($_.fids -contains $fid) -and ($_.remotePort -eq [string]$port -or $_.localPort -eq [string]$port) }).Count
  Say "$id attribution (drop carries our filter id $fid)" $(if ($hit -ge 1) { 'PASS' } else { 'FAIL' }) "events=$hit; engine dump: [$($script:FMap[$fid])]"
}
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


function Layout {
  foreach ($d in "$root\bin", "$root\srv", "$wroot\blocked", "$wroot\allowed") { New-Item -ItemType Directory -Force $d | Out-Null }
  foreach ($n in 'ProbeApp', 'NetServer', 'TokenDump') { if (Test-Path "$Pub\$n\$n.exe") { Copy-Item "$Pub\$n\$n.exe" "$root\bin\$n.exe" -Force } }
  Copy-Item "$root\bin\ProbeApp.exe" "$wroot\blocked\ProbeApp.exe" -Force; Copy-Item "$root\bin\ProbeApp.exe" "$wroot\allowed\ProbeApp.exe" -Force
}
function OwnIPv4 { (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | Select-Object -First 1).IPAddress }
function EnvLine($base) {
  $os = Get-CimInstance Win32_OperatingSystem
  Say 'env' 'INFO' "os=$($os.Caption) build=$($os.BuildNumber) user=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) session=$((Get-Process -Id $PID).SessionId)"
  Say 'baseline' 'INFO' "filters_ours=$($base.ours) wfpEtwSessions=$($base.wfpEtw) fwRules=$($base.fwRules) loopbackExempt=[$($base.loopback)]"
}
function Finish($base, [scriptblock]$extra) {
  try { if ($script:holder -and -not $script:holder.HasExited) { $script:holder.Kill() } } catch {}
  if ($script:capActive) { [void](RunTO 'netsh.exe' 'wfp capture stop' 240000); Say 'cleanup-capture' 'INFO' 'capture was still active -> stopped' }
  if ($extra) { try { & $extra } catch { Say 'cleanup-extra' 'FAIL' $_.Exception.Message } }
  foreach ($k in @($script:servers.Keys)) { try { $script:servers[$k].p.Kill() } catch {} }
  Get-Process ProbeApp, NetServer, TokenDump, MgWfp, MgSvc -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'MgWfp' -or $_.Path -like "$root*" -or $_.Path -like "$wroot*" } | Stop-Process -Force -ErrorAction SilentlyContinue
  Copy-Item "$root\srv\*.log" "$OutDir\raw\" -ErrorAction SilentlyContinue
  foreach ($j in (Get-ChildItem $wroot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })) { & cmd.exe /c rmdir "`"$($j.FullName)`"" 2>&1 | Out-Null }
  Remove-Item $root, $wroot -Recurse -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 2; $after = Snapshot
  Say 'S1 AppPermit WFP objects removed' $(if ($after.ours -eq 0) { 'PASS' } else { 'FAIL' }) $after.state
  Say 'S2 no WFP capture ETW session left' $(if ($after.wfpEtw -eq $base.wfpEtw) { 'PASS' } else { 'FAIL' }) "before=$($base.wfpEtw) after=$($after.wfpEtw)"
  Say 'S3 loopback exemptions unchanged' $(if ($after.loopback -eq $base.loopback) { 'PASS' } else { 'FAIL' }) ''
  Say 'S4 firewall rule count unchanged' $(if ($after.fwRules -eq $base.fwRules) { 'PASS' } else { 'FAIL' }) "before=$($base.fwRules) after=$($after.fwRules)"
  Say 'S5 temp dirs removed' $(if (-not (Test-Path $root) -and -not (Test-Path $wroot)) { 'PASS' } else { 'FAIL' }) "root=$(Test-Path $root) wroot=$(Test-Path $wroot)"
  $left = @(Get-Process ProbeApp, NetServer, TokenDump, MgWfp, MgSvc -ErrorAction SilentlyContinue).Count
  Say 'S6 no leftover test processes' $(if ($left -eq 0) { 'PASS' } else { 'FAIL' }) "left=$left"
}

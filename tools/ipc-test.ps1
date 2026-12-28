<#
 Phase 5b - service + IPC proof-of-concept. Installs a REAL Windows service (LocalSystem) "AppPermitPoc", creates a local STANDARD user,
 and measures: who may change rules, direct WFP access of a standard user, malformed/hostile requests, end-to-end rule (client -> service -> WFP block),
 and what happens to the rule when the service is killed. Cleans up everything it created. Needs an elevated PowerShell.
 Report: artifacts\findings\w510-ipc.md
 EMERGENCY (separate window):  sc.exe stop AppPermitPoc; sc.exe delete AppPermitPoc; net user mgpoc_user /delete; powershell -File .\tools\wfp-rollback.ps1 -Execute
#>
$ErrorActionPreference = 'Continue'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'Run from an elevated PowerShell.'; exit 2 }
$root = Split-Path $PSScriptRoot -Parent
$results = New-Object System.Collections.Generic.List[object]
function Rec($name, $pass, $detail) { $results.Add([pscustomobject]@{ Name = $name; Pass = [bool]$pass; Detail = "$detail" }); Write-Host ("{0}  {1}: {2}" -f ($(if ($pass) { 'PASS' } else { 'FAIL' })), $name, $detail) }
foreach ($proj in @('tests\ProbeApp\ProbeApp.csproj', 'tests\NetServer\NetServer.csproj', 'tools\MgWfp', 'tools\MgSvc')) {
    & dotnet.exe build (Join-Path $root $proj) -nologo -v q
    if ($LASTEXITCODE -ne 0) { Write-Host "build failed ($proj) - nothing was created"; exit 1 }
}
function BinDir($rel, $exe) { (Get-ChildItem (Join-Path $root $rel) -Recurse -Filter $exe | Where-Object { $_.FullName -match '\\bin\\' } | Select-Object -First 1).DirectoryName }
$probeDir = BinDir 'tests\ProbeApp' 'ProbeApp.exe'; $netDir = BinDir 'tests\NetServer' 'NetServer.exe'; $wfpDir = BinDir 'tools\MgWfp' 'MgWfp.exe'; $svcDir0 = BinDir 'tools\MgSvc' 'MgSvc.exe'
$ws = 'C:\mg-test-wfp-ipc'; $svcDir = 'C:\mg-ipc-svc'; $outDir = 'C:\mg-ipc-out'; $user = 'mgpoc_user'; $pw = 'Pocw0rd!' + (Get-Random -Maximum 99999)
$wfp = Join-Path $wfpDir 'MgWfp.exe'
function WfpState { $t = (& $wfp state 2>&1 | Out-String); $o = @{}; foreach ($m in [regex]::Matches($t, '(\w+)=(\S*)')) { $o[$m.Groups[1].Value] = $m.Groups[2].Value }; $o }
function Client($req, $asUser) {
    $f = Join-Path $outDir ('req-' + [guid]::NewGuid().ToString('N') + '.json'); [IO.File]::WriteAllText($f, $req)
    $cl = Join-Path $svcDir 'MgSvc.exe'
    if (-not $asUser) { return ((& $cl client "@$f" 2>&1 | Out-String).Trim()) }
    $of = Join-Path $outDir ('out-' + [guid]::NewGuid().ToString('N') + '.txt')
    $p = Start-Process cmd.exe -ArgumentList "/c `"`"$cl`" client @$f > `"$of`" 2>&1`"" -Credential $script:cred -LoadUserProfile -WindowStyle Hidden -WorkingDirectory 'C:\' -PassThru
    if (-not $p.WaitForExit(30000)) { try { $p.Kill() } catch {}; return 'TIMEOUT' }
    $script:lastUserExit = $p.ExitCode
    if (Test-Path $of) { return ((Get-Content $of -Raw) + '').Trim() } else { return 'NO-OUTPUT' }
}
function J($s) { try { $s | ConvertFrom-Json } catch { $null } }
function Probe($exe, $port) { $o = (& $exe net connect --host 127.0.0.1 --port $port --timeout-ms 4000 2>&1 | Out-String); $j = J (($o -split "`r?`n" | Where-Object { $_ -match '^\s*\{' } | Select-Object -Last 1)); [pscustomobject]@{ Ok = ($j -and $j.success -eq $true); Err = $j.errorName; Raw = $o.Trim() } }
$srvProc = $null; $cleanupNote = @()
try {
    $base = WfpState; Rec 'baseline: WFP has none of our objects' ($base.provider -eq 'absent' -and $base.sublayer -eq 'absent' -and $base.filters_ours -eq '0') "provider=$($base.provider) sublayer=$($base.sublayer) ours=$($base.filters_ours) total=$($base.filters_total)"
    New-Item -ItemType Directory -Force $ws, $svcDir, $outDir | Out-Null
    Copy-Item "$probeDir\*" (New-Item -ItemType Directory -Force "$ws\blocked") -Recurse -Force
    Copy-Item "$svcDir0\*" $svcDir -Recurse -Force
    @{ wfpExe = $wfp } | ConvertTo-Json | Set-Content (Join-Path $svcDir 'mgsvc.json')
    & icacls.exe $outDir /grant 'Users:(OI)(CI)M' | Out-Null
    # wfp dir must be readable by the service (SYSTEM) - it is. The standard user only needs the client in $svcDir (inherits Users:RX from C:\).
    & net.exe user $user $pw /add /y | Out-Null
    $script:cred = New-Object System.Management.Automation.PSCredential(".\$user", (ConvertTo-SecureString $pw -AsPlainText -Force))
    $inAdmins = (& net.exe localgroup Administrators 2>&1 | Out-String) -match $user
    Rec 'test user is a STANDARD user (not in Administrators)' (-not $inAdmins) "member of Administrators: $inAdmins"
    $srvLog = Join-Path $ws 'srv.log'; $srvReady = Join-Path $ws 'srv.ready'
    $srvProc = Start-Process (Join-Path $netDir 'NetServer.exe') -ArgumentList "--bind 127.0.0.1 --port 0 --log `"$srvLog`" --ready-file `"$srvReady`" --duration-ms 600000" -PassThru -WindowStyle Hidden
    for ($i = 0; $i -lt 50 -and -not (Test-Path $srvReady); $i++) { Start-Sleep -Milliseconds 200 }; $port = [int](Get-Content $srvReady)
    $blockedExe = "$ws\blocked\ProbeApp.exe"

    & sc.exe create AppPermitPoc binPath= "$svcDir\MgSvc.exe" start= demand obj= LocalSystem | Out-Null
    & sc.exe start AppPermitPoc | Out-Null
    $up = $false; for ($i = 0; $i -lt 50; $i++) { if ([IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\AppPermitPoc') { $up = $true; break }; Start-Sleep -Milliseconds 200 }
    Rec 'service installed as LocalSystem and its pipe is up' $up ((& sc.exe query AppPermitPoc | Out-String) -replace "\s+", ' ')
    if (-not $up) { throw 'service did not come up' }
    try { $acl = (Get-Acl '\\.\pipe\AppPermitPoc').Sddl } catch { $acl = 'unreadable: ' + $_.Exception.Message }; Write-Host "pipe SDDL: $acl"

    $wh = Join-Path $outDir 'who.txt'; $pw0 = Start-Process cmd.exe -ArgumentList "/c whoami > `"$wh`" 2>&1 & dir `"$svcDir\MgSvc.exe`" >> `"$wh`" 2>&1" -Credential $script:cred -LoadUserProfile -WindowStyle Hidden -WorkingDirectory 'C:\' -PassThru; [void]$pw0.WaitForExit(20000)
    Write-Host ('user smoke: ' + ((Get-Content $wh -Raw -ErrorAction SilentlyContinue) -replace "\s+", ' '))
    $a = J (Client '{"op":"ping"}' $false)
    Rec 'T1 admin ping: service sees an elevated administrator, service itself runs as SYSTEM' ($a.ok -and $a.elevatedAdmin -and $a.service -eq 'NT AUTHORITY\SYSTEM') ($a | ConvertTo-Json -Compress)
    $uraw = Client '{"op":"ping"}' $true; $u = J $uraw; Write-Host "T2 raw: $uraw (exit $script:lastUserExit)"

    Rec 'T2 standard-user ping: allowed to connect, seen as NOT admin' ($u.ok -and -not $u.elevatedAdmin -and $u.who -like "*$user") ("raw: $uraw")
    $us = J (Client '{"op":"status"}' $true); Rec 'T3 standard-user status: allowed' ($us.ok) ($us | ConvertTo-Json -Compress)
    $ur = J (Client (@{ op = 'set-rule'; exe = $blockedExe; port = $port } | ConvertTo-Json -Compress) $true)
    Rec 'T4 standard-user set-rule is DENIED by the service' (-not $ur.ok -and $ur.error -like 'not authorized*') ($ur | ConvertTo-Json -Compress)
    $st = WfpState; Rec 'T4b the denied request changed nothing in WFP' ($st.filters_ours -eq '0' -and $st.provider -eq 'absent') "ours=$($st.filters_ours) provider=$($st.provider)"
    # direct WFP access by the standard user
    $of = Join-Path $outDir 'direct.txt'; Remove-Item $of -ErrorAction SilentlyContinue
    $p = Start-Process cmd.exe -ArgumentList "/c `"`"$wfp`" hold > `"$of`" 2>&1`"" -Credential $script:cred -LoadUserProfile -WindowStyle Hidden -WorkingDirectory 'C:\' -PassThru
    $done = $p.WaitForExit(20000); if (-not $done) { & taskkill.exe /F /T /PID $p.Id | Out-Null }; $txt = if (Test-Path $of) { (Get-Content $of -Raw) + '' } else { '' }
    $afterHold = WfpState
    Rec 'T5 a standard user cannot create WFP objects directly (no READY, nothing created)' ($txt -notmatch 'READY' -and $afterHold.provider -eq 'absent') ("finished=$done output: " + ($txt.Trim() -replace "\s+", ' ').Substring(0, [Math]::Min(300, ($txt.Trim() -replace "\s+", ' ').Length)) + " | provider after=$($afterHold.provider)")

    # hostile input from an ELEVATED client: service must reject and stay alive
    $bad = [ordered]@{
        'not json'                = 'this is not json'
        'oversize (6000 bytes)'   = ('{"op":"ping","pad":"' + ('A' * 6000) + '"}')
        'missing op'              = '{"x":1}'
        'unknown op'              = '{"op":"format-c"}'
        'op is not a string'      = '{"op":["set-rule"]}'
        'deeply nested json'      = ('[' * 40) + (']' * 40)
        'non-canonical path (..)' = (@{ op = 'set-rule'; exe = "$ws\blocked\..\blocked\ProbeApp.exe"; port = $port } | ConvertTo-Json -Compress)
        'UNC path'                = (@{ op = 'set-rule'; exe = "\\localhost\c`$\mg-test-wfp-ipc\blocked\ProbeApp.exe"; port = $port } | ConvertTo-Json -Compress)
        'outside the allow-list'  = (@{ op = 'set-rule'; exe = 'C:\Windows\System32\ProbeApp.exe'; port = $port } | ConvertTo-Json -Compress)
        'port 0'                  = (@{ op = 'set-rule'; exe = $blockedExe; port = 0 } | ConvertTo-Json -Compress)
        'port 70000'              = (@{ op = 'set-rule'; exe = $blockedExe; port = 70000 } | ConvertTo-Json -Compress)
        'port is a string'        = (@{ op = 'set-rule'; exe = $blockedExe; port = 'x' } | ConvertTo-Json -Compress)
    }
    foreach ($k in $bad.Keys) { $r = J (Client $bad[$k] $false); Rec "T6 hostile input rejected: $k" ($r -and -not $r.ok) (($r | ConvertTo-Json -Compress)) }
    $alive = J (Client '{"op":"ping"}' $false); Rec 'T6b service still alive and answering after all hostile input' ($alive.ok) ($alive | ConvertTo-Json -Compress)
    $st = WfpState; Rec 'T6c hostile input created nothing in WFP' ($st.filters_ours -eq '0' -and $st.provider -eq 'absent') "ours=$($st.filters_ours)"

    # end to end
    $p0 = Probe $blockedExe $port; Rec 'T7 pre: the test app connects to the local server' $p0.Ok $p0.Raw
    $sr = J (Client (@{ op = 'set-rule'; exe = $blockedExe; port = $port } | ConvertTo-Json -Compress) $false); Rec 'T7 admin set-rule accepted and applied by the engine' ($sr.ok) ($sr | ConvertTo-Json -Compress)
    $st = WfpState; Rec 'T7b independent WFP view: exactly 1 filter of ours' ($st.filters_ours -eq '1') "ours=$($st.filters_ours)"
    $p1 = Probe $blockedExe $port; Rec 'T7c the app is now blocked (end to end: client -> service -> WFP)' (-not $p1.Ok -and $p1.Err -eq 'AccessDenied') "ok=$($p1.Ok) err=$($p1.Err)"
    $us = J (Client '{"op":"status"}' $true); Rec 'T7d a standard user can SEE the rule status' ($us.ok -and $us.ruleActive) ($us | ConvertTo-Json -Compress)
    $urm = J (Client '{"op":"remove-rule"}' $true); $p1b = Probe $blockedExe $port; Rec 'T7e a standard user cannot REMOVE the rule' (-not $urm.ok -and -not $p1b.Ok) ("reply: " + ($urm | ConvertTo-Json -Compress) + "; app still blocked: " + (-not $p1b.Ok))
    $rm = J (Client '{"op":"remove-rule"}' $false); Start-Sleep -Milliseconds 800; $p2 = Probe $blockedExe $port
    Rec 'T7f admin remove-rule: the app connects again' ($rm.ok -and $p2.Ok) ("reply: " + ($rm | ConvertTo-Json -Compress) + "; connects: $($p2.Ok)")
    $st = WfpState; Rec 'T7g after removal WFP is clean (independent view)' ($st.filters_ours -eq '0' -and $st.provider -eq 'absent' -and $st.sublayer -eq 'absent') "ours=$($st.filters_ours) provider=$($st.provider) sublayer=$($st.sublayer)"

    # service death
    $sr = J (Client (@{ op = 'set-rule'; exe = $blockedExe; port = $port } | ConvertTo-Json -Compress) $false); $pb = Probe $blockedExe $port
    Rec 'T8 pre: rule active and the app is blocked' ($sr.ok -and -not $pb.Ok) "set-rule ok=$($sr.ok); app connects=$($pb.Ok)"
    & taskkill.exe /F /IM MgSvc.exe | Out-Null; Start-Sleep -Seconds 3
    $svcState = (& sc.exe query AppPermitPoc | Out-String) -replace "\s+", ' '
    $pa = Probe $blockedExe $port; $st = WfpState
    Rec 'T8 MEASUREMENT: after the service is killed the dynamic rule is GONE (fail-open: the app is no longer blocked)' ($pa.Ok -and $st.filters_ours -eq '0') "app connects=$($pa.Ok); ours=$($st.filters_ours); service: $svcState"
    $svcLog = Get-Content (Join-Path $svcDir 'mgsvc.log') -ErrorAction SilentlyContinue
}
catch { Rec 'EXCEPTION' $false $_.Exception.Message }
finally {
    & sc.exe stop AppPermitPoc 2>&1 | Out-Null; Start-Sleep 1; & taskkill.exe /F /IM MgSvc.exe 2>&1 | Out-Null; & sc.exe delete AppPermitPoc 2>&1 | Out-Null
    & net.exe user $user /delete 2>&1 | Out-Null
    if ($srvProc) { try { $srvProc.Kill() } catch {} }
    Get-Process ProbeApp, NetServer, MgWfp -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $logCopy = Join-Path $svcDir 'mgsvc.log'; $svcLog = if (Test-Path $logCopy) { Get-Content $logCopy } else { @() }
    Start-Sleep 1
    foreach ($d in @($ws, $svcDir, $outDir)) { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
    $fin = WfpState
    Rec 'FINAL: WFP clean, service removed, test user removed, folders removed' ($fin.provider -eq 'absent' -and $fin.sublayer -eq 'absent' -and $fin.filters_ours -eq '0' -and -not (Test-Path $ws) -and -not (Test-Path $svcDir) -and -not ((& sc.exe query AppPermitPoc 2>&1 | Out-String) -match 'SERVICE_NAME') -and -not ((& net.exe user 2>&1 | Out-String) -match $user)) "provider=$($fin.provider) ours=$($fin.filters_ours)"
}
$all = ($results | Where-Object { -not $_.Pass }).Count -eq 0
$md = @('# Phase 5b - service + IPC proof of concept', '', "Verdict: **$(if ($all) { 'PASS' } else { 'FAIL' })**", '', "Pipe SDDL: ``$acl``", '', '| check | result | detail |', '|---|---|---|')
foreach ($r in $results) { $md += ('| {0} | {1} | {2} |' -f $r.Name, $(if ($r.Pass) { 'PASS' } else { 'FAIL' }), ($r.Detail -replace '\|', '/' -replace "`r?`n", ' ')) }
$md += ''; $md += '## Service log'; $md += ($svcLog | ForEach-Object { '- ' + $_ })
$md += ''; $md += 'NOT tested: remote (network) pipe clients, service restart/recovery policy, installer, multi-user sessions, interactive UI process talking to the service from a real desktop session, persistent (fail-closed) rules through the service.'
$dir = Join-Path $root 'artifacts\findings'; New-Item -ItemType Directory -Force $dir | Out-Null; $md | Set-Content (Join-Path $dir 'w510-ipc.md')
Write-Host "`nVerdict: $(if ($all) { 'PASS' } else { 'FAIL' })  Report: $dir\w510-ipc.md"
exit $(if ($all) { 0 } else { 1 })

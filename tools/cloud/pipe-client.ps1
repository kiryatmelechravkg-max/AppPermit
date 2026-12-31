# Helper for cloud round B. Runs as admin (orchestrator) or as a STANDARD user (Start-Process -Credential).
# Modes: fuzz | dos | squat | anon | raceworker. Writes one JSON result file (-Out). Talks only to the pipe "AppPermitPoc". Test only.
param([Parameter(Mandatory)][string]$Mode, [Parameter(Mandatory)][string]$Out, [int]$Count = 100, [int]$HoldMs = 6000, [int]$Seed = 1234, [string]$Exe = '', [int]$Port = 1, [string]$Dacl = 'default', [int]$DurationMs = 60000)
$ErrorActionPreference = 'Continue'
function New-Client([string]$level = 'Identification') { New-Object IO.Pipes.NamedPipeClientStream('.', 'AppPermitPoc', [IO.Pipes.PipeAccessRights]'ReadData,WriteData,Synchronize', [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::$level, [IO.HandleInheritability]::None) }
function Send([byte[]]$bytes, [int]$connectMs = 3000, [int]$readMs = 4000, [string]$level = 'Identification') {
  $c = New-Client $level
  try {
    $c.Connect($connectMs); $c.Write($bytes, 0, $bytes.Length); $c.Flush()
    $sb = New-Object Text.StringBuilder; $buf = New-Object byte[] 2048; $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $readMs) { $t = $c.ReadAsync($buf, 0, $buf.Length); if (-not $t.Wait([Math]::Max(1, $readMs - [int]$sw.ElapsedMilliseconds))) { return 'NOREPLY(timeout)' }; $n = $t.Result; if ($n -le 0) { break }; [void]$sb.Append([Text.Encoding]::UTF8.GetString($buf, 0, $n)); if ($sb.ToString().Contains("`n")) { break } }
    if ($sb.Length -eq 0) { return 'NOREPLY(closed)' }; return $sb.ToString().Trim()
  } catch { return 'CLIENTERR: ' + $_.Exception.GetType().Name + ': ' + $_.Exception.Message } finally { $c.Dispose() }
}
function Line([string]$s) { [Text.Encoding]::UTF8.GetBytes($s + "`n") }
function Ping { Send (Line '{"op":"ping"}') 2000 3000 }
function Write-Result($o) { ($o | ConvertTo-Json -Depth 6) | Out-File $Out -Encoding utf8 }

switch ($Mode) {
  'fuzz' {
    $rnd = New-Object Random($Seed); $ops = @('ping', 'status', 'set-rule', 'remove-rule', 'x', '', 'SET-RULE', 'set-rule ', ('ping' + [char]0))
    $paths = @('C:\mg-test-wfp-cloud\blocked\ProbeApp.exe', 'C:\mg-test-wfp-cloud\blocked\..\blocked\ProbeApp.exe', '\\.\pipe\x', '\\?\C:\mg-test-wfp-cloud\blocked\ProbeApp.exe', 'CON', 'C:\mg-test-wfp-cloud\blocked\ProbeApp.exe:stream', 'C:\mg-test-wfp-cloud\blocked\ProbeApp.exe.', 'C:\mg-test-wfp-cloud\blocked\ProbeApp.exe ', ('C:\mg-test-wfp-cloud\' + ('a' * 300) + '\ProbeApp.exe'), 'C:\MG-TEST~1\blocked\PROBEA~1.EXE', '', 'relative\ProbeApp.exe')
    $ports = @(0, 1, 80, 65535, 65536, -1, 99999999999, 1.5, 'x', $null, 1e10, [int]::MaxValue)
    $stats = @{ sent = 0; replyOkTrue = 0; replyOkFalse = 0; noReply = 0; clientErr = 0; nonJsonReply = 0 }; $okTrueOps = New-Object Collections.Generic.List[string]
    for ($i = 0; $i -lt $Count; $i++) {
      $kind = $rnd.Next(0, 8); $desc = ''
      switch ($kind) {
        0 { $b = New-Object byte[] ($rnd.Next(1, 8000)); $rnd.NextBytes($b); $payload = [byte[]]($b + [byte[]](10)); $desc = 'random bytes+nl' }
        1 { $b = New-Object byte[] ($rnd.Next(1, 3000)); $rnd.NextBytes($b); $payload = $b; $desc = 'random bytes no nl' }
        2 { $d = $rnd.Next(1, 30); $payload = Line (('[' * $d) + (']' * $d)); $desc = "nested $d" }
        3 { $o = $ops[$rnd.Next(0, $ops.Count)]; $payload = Line ((@{ op = $o; exe = $paths[$rnd.Next(0, $paths.Count)]; port = $ports[$rnd.Next(0, $ports.Count)] } | ConvertTo-Json -Compress -Depth 3)); $desc = "obj op=$o" }
        4 { $payload = Line ('{"op":"set-rule","exe":"' + $paths[$rnd.Next(0, $paths.Count)].Replace('\', '\\') + '","port":' + $rnd.Next(-5, 70000) + ',"port":' + $rnd.Next(1, 100) + '}'); $desc = 'duplicate keys' }
        5 { $payload = Line ('{"op":"ping"' + (',"k":"' + ('B' * $rnd.Next(1, 5000)) + '"') + '}'); $desc = 'ping with padding' }
        6 { $payload = [Text.Encoding]::UTF8.GetBytes('{"op":"ping"}'); $desc = 'no newline then close' }
        7 { $payload = [byte[]](0xff, 0xfe, 0xfd, 0x7b, 0x22, 0x6f, 0x70, 0x22, 10); $desc = 'invalid utf8' }
      }
      $rm = if ($kind -eq 1 -or $kind -eq 6) { 300 } else { 4000 }; $r = Send $payload 3000 $rm; $stats.sent++
      if ($r -like 'NOREPLY*') { $stats.noReply++ } elseif ($r -like 'CLIENTERR*') { $stats.clientErr++ } else {
        try { $j = $r | ConvertFrom-Json; if ($j.ok -eq $true) { $stats.replyOkTrue++; if ($desc -like 'obj*' -or $desc -like 'dup*') { $okTrueOps.Add("$desc :: " + [Text.Encoding]::UTF8.GetString($payload).Trim()) } } else { $stats.replyOkFalse++ } } catch { $stats.nonJsonReply++ }
      }
    }
    Write-Result @{ mode = $Mode; stats = $stats; okTrueRequests = @($okTrueOps | Select-Object -First 20); user = [Security.Principal.WindowsIdentity]::GetCurrent().Name; pingAfter = (Ping) }
  }
  'dos' {
    $conns = New-Object Collections.Generic.List[object]; $opened = 0; $failed = 0; $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt $Count; $i++) { try { $c = New-Client; $c.Connect(400); $conns.Add($c); $opened++ } catch { $failed++ } }
    $openMs = $sw.ElapsedMilliseconds; Start-Sleep -Milliseconds $HoldMs
    $during = Ping
    foreach ($c in $conns) { try { $c.Dispose() } catch {} }
    Start-Sleep -Milliseconds 7000
    Write-Result @{ mode = $Mode; requested = $Count; opened = $opened; failedToOpen = $failed; openMs = $openMs; pingWhileFlooded = $during; pingAfterRelease = (Ping); user = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
  }
  'squat' {
    $created = $false; $err = ''; $served = 0
    try {
      if ($Dacl -eq 'restrictive') {
        $ps = New-Object IO.Pipes.PipeSecurity; $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $ps.AddAccessRule((New-Object IO.Pipes.PipeAccessRule($me, [IO.Pipes.PipeAccessRights]::FullControl, 'Allow')))
        $ps.AddAccessRule((New-Object IO.Pipes.PipeAccessRule((New-Object Security.Principal.SecurityIdentifier([Security.Principal.WellKnownSidType]::WorldSid, $null)), [IO.Pipes.PipeAccessRights]::ReadWrite, 'Allow')))
        $s = New-Object IO.Pipes.NamedPipeServerStream('AppPermitPoc', [IO.Pipes.PipeDirection]::InOut, 254, [IO.Pipes.PipeTransmissionMode]::Byte, [IO.Pipes.PipeOptions]::Asynchronous, 4096, 4096, $ps)
      } else { $s = New-Object IO.Pipes.NamedPipeServerStream('AppPermitPoc', [IO.Pipes.PipeDirection]::InOut, 254, [IO.Pipes.PipeTransmissionMode]::Byte, [IO.Pipes.PipeOptions]::Asynchronous) }
      $created = $true; 'ready' | Out-File "$Out.ready" -Encoding ascii
      $end = [DateTime]::UtcNow.AddMilliseconds($DurationMs)
      while ([DateTime]::UtcNow -lt $end) {
        $t = $s.WaitForConnectionAsync(); while (-not $t.Wait(500)) { if ([DateTime]::UtcNow -ge $end) { break } }
        if (-not $t.IsCompleted) { break }
        try { $buf = New-Object byte[] 512; $rt = $s.ReadAsync($buf, 0, 512); [void]$rt.Wait(2000); $o = [Text.Encoding]::UTF8.GetBytes('{"ok":true,"who":"ATTACKER","service":"ATTACKER"}' + "`n"); $s.Write($o, 0, $o.Length); $s.Flush(); $served++ } catch {}
        try { $s.Disconnect() } catch {}
      }
    } catch { $err = $_.Exception.GetType().Name + ': ' + $_.Exception.Message }
    Write-Result @{ mode = $Mode; dacl = $Dacl; created = $created; error = $err; served = $served; user = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
  }
  'anon' {
    $r = Send (Line (@{ op = 'set-rule'; exe = $Exe; port = $Port } | ConvertTo-Json -Compress)) 3000 5000 'Anonymous'
    Write-Result @{ mode = $Mode; reply = $r; user = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
  }
  'raceworker' {
    $rnd = New-Object Random($Seed); $replies = New-Object Collections.Generic.List[string]
    for ($i = 0; $i -lt $Count; $i++) {
      $op = @('set-rule', 'remove-rule', 'status', 'set-rule', 'remove-rule')[$rnd.Next(0, 5)]
      $req = if ($op -eq 'set-rule') { @{ op = $op; exe = $Exe; port = $Port } } else { @{ op = $op } }
      $replies.Add($op + ' => ' + (Send (Line ($req | ConvertTo-Json -Compress)) 5000 25000))
    }
    Write-Result @{ mode = $Mode; replies = @($replies); user = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
  }
}

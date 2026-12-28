<#
 Phase 3.2.2 - FOUR Block filters (one transaction) (test EXE copy, loopback, one port), dynamic, with watchdog.
 Runs the loopback control matrix (IPv4 + IPv6, TCP), a read-only scan of existing ALE filters, and a temporary
 `netsh wfp capture` mechanics test. Needs an elevated PowerShell. Report: artifacts\findings\w322-block4.md
 EMERGENCY (separate window):  powershell -File .\tools\wfp-rollback.ps1 -Execute -StopCapture
                               powershell -File .\tools\cleanup-poc.ps1
#>
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'Run from an elevated PowerShell.'; exit 2 }
Write-Host 'EMERGENCY COMMAND: powershell -File .\tools\wfp-rollback.ps1 -Execute -StopCapture'
$root = Split-Path $PSScriptRoot -Parent
foreach ($proj in @('tests\ProbeApp\ProbeApp.csproj', 'tests\NetServer\NetServer.csproj', 'tools\MgWfp')) {
    & dotnet.exe build (Join-Path $root $proj) -nologo -v q
    if ($LASTEXITCODE -ne 0) { Write-Host "build failed ($proj) - nothing was created"; exit 1 }
}
$capBefore = (& netsh.exe wfp capture status 2>&1 | Out-String).Trim()
Write-Host "capture status before: $capBefore"
$rc = 1
try { & dotnet.exe run --no-build --project (Join-Path $PSScriptRoot 'MgWfp') -- s322; $rc = $LASTEXITCODE }
finally {
    # only stop a capture if none was running before we started
    if ($capBefore -match 'No capture is in progress') {
        $now = (& netsh.exe wfp capture status 2>&1 | Out-String).Trim()
        if ($now -notmatch 'No capture is in progress') { Write-Host 'finally: stopping capture we started'; & netsh.exe wfp capture stop }
    }
    Get-Process ProbeApp, NetServer -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Get-ChildItem 'C:\' -Directory -Filter 'mg-test-wfp-*' -ErrorAction SilentlyContinue | ForEach-Object { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
}
Write-Host "`n== leftovers check (independent of the program)"
Get-Process ProbeApp, NetServer -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "STILL RUNNING: $($_.Name) $($_.Id)" }
Get-ChildItem 'C:\' -Directory -Filter 'mg-test-wfp-*' -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "STILL EXISTS: $($_.FullName)" }
Write-Host '-- logman query -ets (names only)'; & logman.exe query -ets | Select-String -Pattern 'wfp|WFP' | ForEach-Object { Write-Host $_.Line }
Write-Host '-- netsh wfp capture status'; & netsh.exe wfp capture status
exit $rc

# Read-only diagnostics for CI. Creates no WFP filters.
$ErrorActionPreference = 'Continue'
$w = Join-Path $env:RUNNER_TEMP 'diag'; New-Item -ItemType Directory -Force $w | Out-Null
Write-Host "== signing (as the tests do it)"
$exe = Join-Path $w 'a.exe'; Copy-Item (Get-Command dotnet).Source $exe  # unsigned copy placeholder
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=diag' -CertStoreLocation Cert:\CurrentUser\My
$pfx = Join-Path $w 'd.pfx'; $pw = ConvertTo-SecureString 'x' -AsPlainText -Force
Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $pw | Out-Null
Remove-Item $cert.PSPath
$c = Get-PfxCertificate -FilePath $pfx 2>&1; Write-Host "Get-PfxCertificate: $c"
$ps5 = (Get-Command powershell.exe).Source; Write-Host "powershell.exe = $ps5"
& powershell.exe -NoProfile -NonInteractive -Command "`$PSVersionTable.PSVersion.ToString(); Get-Command Set-AuthenticodeSignature | Out-String"
$apphost = Get-ChildItem tests\ProbeApp\bin -Recurse -Filter ProbeApp.exe | Select-Object -First 1
if ($apphost) {
  $t = Join-Path $w 'probe.exe'; Copy-Item $apphost.FullName $t
  & powershell.exe -NoProfile -NonInteractive -Command "`$c=Get-PfxCertificate -FilePath '$pfx'; `$r=Set-AuthenticodeSignature -FilePath '$t' -Certificate `$c -HashAlgorithm SHA256; `$r.Status.ToString()+' | '+`$r.StatusMessage"
  Write-Host ("signature after: " + (Get-AuthenticodeSignature $t).Status)
}
Write-Host "== wfp capture cab"
netsh wfp capture start file="$w\c.cab"; Start-Sleep 2
$null = (Test-NetConnection 127.0.0.1 -Port 1 -WarningAction SilentlyContinue)
netsh wfp capture stop
Get-ChildItem $w | Format-Table Name, Length | Out-String | Write-Host
$cab = Join-Path $w 'c.cab'
if (Test-Path $cab) {
  Write-Host "-- expand -D"; & expand.exe -D $cab
  New-Item -ItemType Directory -Force "$w\x" | Out-Null
  Write-Host "-- expand -F:* (as the tool does)"; & expand.exe -F:* $cab "$w\x"; Write-Host "exit=$LASTEXITCODE"
  Write-Host "-- expand cab dest (no -F)"; & expand.exe $cab -F:* "$w\x"; Write-Host "exit=$LASTEXITCODE"
  Get-ChildItem "$w\x" -Recurse | Format-Table FullName, Length | Out-String | Write-Host
}
Write-Host "== ACL of runner temp"
icacls $env:RUNNER_TEMP

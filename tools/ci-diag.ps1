# Read-only diagnostics for CI. Creates no WFP filters.
$ErrorActionPreference = 'Continue'
$w = Join-Path $env:RUNNER_TEMP 'diag'; New-Item -ItemType Directory -Force $w | Out-Null
function RunT($exe, $argl, $sec) { $o="$w\o.txt"; $p = Start-Process $exe -ArgumentList $argl -NoNewWindow -PassThru -RedirectStandardOutput $o -RedirectStandardError "$w\e.txt"; if (-not $p.WaitForExit($sec*1000)) { Write-Host "TIMEOUT $exe $argl"; try { $p.Kill() } catch {} } else { Write-Host "$exe $argl exit=$($p.ExitCode)" }; Get-Content $o, "$w\e.txt" -ErrorAction SilentlyContinue | Write-Host }

Write-Host "== wfp capture cab"
RunT 'netsh.exe' "wfp capture start file=$w\c.cab" 60
Start-Sleep 2
try { $t=[Net.Sockets.TcpClient]::new(); $t.ConnectAsync('127.0.0.1',1).Wait(2000) | Out-Null } catch {}
RunT 'netsh.exe' 'wfp capture stop' 120
Get-ChildItem $w | Format-Table Name, Length | Out-String | Write-Host
$cab = Join-Path $w 'c.cab'
if (Test-Path $cab) {
  Write-Host "-- expand -D"; RunT "expand.exe" "-D $cab" 60
  New-Item -ItemType Directory -Force "$w\x" | Out-Null
  Write-Host "-- expand -F:* (as the tool does)"; RunT "expand.exe" "-F:* $cab $w\x" 60
  Write-Host "-- expand cab dest (no -F)"; RunT "expand.exe" "$cab -F:* $w\x" 60
  Write-Host "-- tar -tf"; RunT "tar.exe" "-tf $cab" 60
  New-Item -ItemType Directory -Force "$w\t" | Out-Null
  Write-Host "-- tar -xf"; RunT "tar.exe" "-xf $cab -C $w\t" 120
  Get-ChildItem "$w\t" -Recurse | Format-Table FullName, Length | Out-String | Write-Host
  Get-ChildItem "$w\x" -Recurse | Format-Table FullName, Length | Out-String | Write-Host
}
Write-Host "== signing (as the tests do it)"
$exe0 = (Get-ChildItem tests\ProbeApp\bin -Recurse -Filter ProbeApp.exe | Select-Object -First 1).FullName
$rsa = [Security.Cryptography.RSA]::Create(2048)
$req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=diag', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
$oids = [Security.Cryptography.OidCollection]::new(); [void]$oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
$req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $true))
$cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
$pfx = Join-Path $w 'd.pfx'; [IO.File]::WriteAllBytes($pfx, $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx))
$t = Join-Path $w 'probe.exe'; Copy-Item $exe0 $t
$cmd = "`$c=Get-PfxCertificate -FilePath '$pfx'; `$r=Set-AuthenticodeSignature -FilePath '$t' -Certificate `$c -HashAlgorithm SHA256; `$r.Status.ToString()+' | '+`$r.StatusMessage"
RunT 'powershell.exe' "-NoProfile -NonInteractive -Command `"$cmd`"" 90
Write-Host ("signature after (pwsh): " + (Get-AuthenticodeSignature $t).Status + " signer=" + (Get-AuthenticodeSignature $t).SignerCertificate.Subject)
Write-Host "== why the Security module does not load in powershell.exe"
RunT 'powershell.exe' '-NoProfile -NonInteractive -Command "$env:PSModulePath; Import-Module Microsoft.PowerShell.Security -ErrorAction Continue; $Error | Out-String; (Get-Module -ListAvailable Microsoft.PowerShell.Security | Out-String)"' 60
Write-Host "== ACL of runner temp"
icacls $env:RUNNER_TEMP

# Runs one PoC part on the CI runner and stores console output next to the report. Research only.
param([Parameter(Mandatory)][ValidateSet('p1', 'p2', 'p3', 'p5')][string]$Part, [Parameter(Mandatory)][string]$OutDir, [int]$TimeoutSec = 1080)
New-Item -ItemType Directory -Force $OutDir | Out-Null
$env:PSModulePath = "$env:ProgramFiles\WindowsPowerShell\Modules;$env:SystemRoot\system32\WindowsPowerShell\v1.0\Modules"
$log = Join-Path $OutDir "$Part-console.txt"
switch ($Part) {
  'p1' { $exe = 'C:\mg-pub\PocTool\PocTool.exe'; $a = "poc1 --outdir `"$OutDir`"" }
  'p2' { $exe = 'C:\mg-pub\PocTool\PocTool.exe'; $a = "poc2 --outdir `"$OutDir`"" }
  'p3' { $exe = 'powershell.exe'; $a = "-NoProfile -ExecutionPolicy Bypass -File tools\poc\poc3.ps1 -OutDir `"$OutDir\p3`"" }
  'p5' { $exe = 'powershell.exe'; $a = "-NoProfile -ExecutionPolicy Bypass -File tools\poc\poc5.ps1 -OutDir `"$OutDir\p5`"" }
}
$proc = Start-Process $exe -ArgumentList $a -PassThru -NoNewWindow -RedirectStandardOutput $log -RedirectStandardError "$log.err"
$null = $proc.Handle
if (-not $proc.WaitForExit($TimeoutSec * 1000)) { "poc | $Part | FAIL | TIMEOUT after ${TimeoutSec}s, killed" | Add-Content $log; taskkill /T /F /PID $proc.Id | Out-Null }
Write-Host "$Part exit=$($proc.ExitCode)"; Get-Content $log -ErrorAction SilentlyContinue | Select-Object -Last 200

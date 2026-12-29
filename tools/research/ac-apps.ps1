# AppContainer app behaviour from an interactive-session launcher: GUI app, TCP without / with internetClient. CreateProcessW route (proven).
param([Parameter(Mandatory)][string]$OutDir)
$root = 'C:\mg-research-ac'; New-Item -ItemType Directory -Force $OutDir, "$root\out" | Out-Null
$report = Join-Path $OutDir 'ac-apps.txt'; '' | Out-File $report -Encoding utf8
function Say($check, $status, $detail) { $l = "ac-apps | $check | $status | $detail"; Write-Host $l; Add-Content $report $l -Encoding utf8 }
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class MgApps {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct SI { public int cb; public string r; public string desk; public string title; public int x,y,xs,ys,xc,yc,fill,flags; public short show, cb2; public IntPtr r2, hin, hout, herr; }
  [StructLayout(LayoutKind.Sequential)] public struct SIEX { public SI si; public IntPtr attrs; }
  [StructLayout(LayoutKind.Sequential)] public struct PI { public IntPtr hp, ht; public int pid, tid; }
  [StructLayout(LayoutKind.Sequential)] public struct SECCAP { public IntPtr sid; public IntPtr caps; public uint count; public uint reserved; }
  [StructLayout(LayoutKind.Sequential)] public struct SIDATTR { public IntPtr sid; public uint attrs; }
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int CreateAppContainerProfile(string n, string d, string desc, IntPtr caps, uint cc, out IntPtr sid);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeriveAppContainerSidFromAppContainerName(string n, out IntPtr sid);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeleteAppContainerProfile(string n);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool ConvertSidToStringSid(IntPtr sid, out string s);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool ConvertStringSidToSid(string s, out IntPtr sid);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool UpdateProcThreadAttribute(IntPtr l, uint f, IntPtr a, IntPtr v, IntPtr sz, IntPtr pv, IntPtr rs);
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CreateProcessW(string app, string cmd, IntPtr pa, IntPtr ta, bool inh, uint fl, IntPtr env, string cwd, ref SIEX si, out PI pi);
  [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
  public static string Launch(IntPtr sid, string capSid, string cmd, bool wait, out int pid) {
    pid = 0;
    IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size); IntPtr list = Marshal.AllocHGlobal(size);
    if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) return "Init failed " + Marshal.GetLastWin32Error();
    SECCAP sc = new SECCAP(); sc.sid = sid;
    if (!string.IsNullOrEmpty(capSid)) { IntPtr cs; ConvertStringSidToSid(capSid, out cs); SIDATTR a = new SIDATTR(); a.sid = cs; a.attrs = 4; IntPtr ap = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SIDATTR))); Marshal.StructureToPtr(a, ap, false); sc.caps = ap; sc.count = 1; }
    IntPtr scp = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SECCAP))); Marshal.StructureToPtr(sc, scp, false);
    if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x20009, scp, (IntPtr)Marshal.SizeOf(typeof(SECCAP)), IntPtr.Zero, IntPtr.Zero)) return "Update failed " + Marshal.GetLastWin32Error();
    SIEX si = new SIEX(); si.si.cb = Marshal.SizeOf(typeof(SIEX)); si.attrs = list; PI pi;
    if (!CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x80000, IntPtr.Zero, "C:\\Windows\\System32", ref si, out pi)) return "CreateProcessW failed " + Marshal.GetLastWin32Error();
    pid = pi.pid; if (wait) WaitForSingleObject(pi.hp, 40000); return "ok";
  }
}
'@
$name = 'mg.research.apps'
[void][MgApps]::DeleteAppContainerProfile($name)
$sid = [IntPtr]::Zero; $hr = [MgApps]::CreateAppContainerProfile($name, $name, $name, [IntPtr]::Zero, 0, [ref]$sid)
if ($hr -ne 0) { [void][MgApps]::DeriveAppContainerSidFromAppContainerName($name, [ref]$sid) }
$str = ''; [void][MgApps]::ConvertSidToStringSid($sid, [ref]$str)
icacls "$root\out" /grant "*${str}:(OI)(CI)M" | Out-Null
Say 'container' 'INFO' "$str session=$((Get-Process -Id $PID).SessionId)"
function Tcp($tag, $cap) {
  $f = "$root\out\tcp-$tag.txt"; Remove-Item $f -Force -ErrorAction SilentlyContinue
  $sc = "$root\out\tcp-$tag.ps1"
  "`$r = try { `$c = New-Object Net.Sockets.TcpClient; `$t = `$c.ConnectAsync('1.1.1.1', 443); if (`$t.Wait(8000) -and `$c.Connected) { 'CONNECTED' } else { 'FAILED timeout' } } catch { 'FAILED ' + `$_.Exception.InnerException.Message }; `$r" | Out-File $sc -Encoding ascii
  $cmd = "C:\Windows\System32\cmd.exe /c ""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sc > $f 2>&1 & echo exit=%errorlevel%>> $f"""
  $pid0 = 0; $r = [MgApps]::Launch($sid, $cap, $cmd, $true, [ref]$pid0)
  $o = ((Get-Content $f -Raw -ErrorAction SilentlyContinue) + '').Trim() -replace '\s+', ' '
  return "$r | $o"
}
try {
  $n = Tcp 'nocap' ''
  Say 'tcp-no-capability' $(if ($n -match 'FAILED') { 'PASS' } else { 'FAIL' }) $n
  $w = Tcp 'inet' 'S-1-15-3-1'
  Say 'tcp-with-internetClient' $(if ($w -match 'CONNECTED') { 'PASS' } else { 'FAIL' }) $w

  # GUI app
  $pidN = 0; $r = [MgApps]::Launch($sid, '', 'C:\Windows\System32\notepad.exe', $false, [ref]$pidN)
  Start-Sleep 6
  $p = Get-Process -Id $pidN -ErrorAction SilentlyContinue
  Say 'gui-notepad-in-container' $(if ($p -and -not $p.HasExited) { 'PASS' } else { 'FAIL' }) "launch=$r pid=$pidN alive=$([bool]($p -and -not $p.HasExited)) mainWindow=$(if ($p) { $p.MainWindowHandle -ne 0 } else { 'n/a' }) title=[$(if ($p) { $p.MainWindowTitle })]"
  if ($p) { try { $p.Kill() } catch {} }
} catch { Say 'error' 'FAIL' $_.Exception.Message }
finally { [void][MgApps]::DeleteAppContainerProfile($name); Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue }

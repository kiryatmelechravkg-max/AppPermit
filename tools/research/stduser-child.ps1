# Runs as a STANDARD local user (via Start-Process -Credential). Creates its own AppContainer profile and launches a process in it.
param([Parameter(Mandatory)][string]$Dir)
$res = "$Dir\std-result.txt"
function W($m) { Add-Content $res $m -Encoding utf8 }
W "user=$env:USERNAME admin=$(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) session=$((Get-Process -Id $PID).SessionId)"
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class MgStd {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct SI { public int cb; public string r; public string desk; public string title; public int x,y,xs,ys,xc,yc,fill,flags; public short show, cb2; public IntPtr r2, hin, hout, herr; }
  [StructLayout(LayoutKind.Sequential)] public struct SIEX { public SI si; public IntPtr attrs; }
  [StructLayout(LayoutKind.Sequential)] public struct PI { public IntPtr hp, ht; public int pid, tid; }
  [StructLayout(LayoutKind.Sequential)] public struct SECCAP { public IntPtr sid; public IntPtr caps; public uint count; public uint reserved; }
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int CreateAppContainerProfile(string n, string d, string desc, IntPtr caps, uint cc, out IntPtr sid);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeriveAppContainerSidFromAppContainerName(string n, out IntPtr sid);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeleteAppContainerProfile(string n);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool ConvertSidToStringSid(IntPtr sid, out string s);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool UpdateProcThreadAttribute(IntPtr l, uint f, IntPtr a, IntPtr v, IntPtr sz, IntPtr pv, IntPtr rs);
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CreateProcessW(string app, string cmd, IntPtr pa, IntPtr ta, bool inh, uint fl, IntPtr env, string cwd, ref SIEX si, out PI pi);
  [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
  public static string Launch(IntPtr sid, string cmd) {
    IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size); IntPtr list = Marshal.AllocHGlobal(size);
    if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) return "Init failed " + Marshal.GetLastWin32Error();
    SECCAP sc = new SECCAP(); sc.sid = sid; IntPtr scp = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SECCAP))); Marshal.StructureToPtr(sc, scp, false);
    if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x20009, scp, (IntPtr)Marshal.SizeOf(typeof(SECCAP)), IntPtr.Zero, IntPtr.Zero)) return "Update failed " + Marshal.GetLastWin32Error();
    SIEX si = new SIEX(); si.si.cb = Marshal.SizeOf(typeof(SIEX)); si.attrs = list; PI pi;
    if (!CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x80000, IntPtr.Zero, "C:\\Windows\\System32", ref si, out pi)) return "CreateProcessW failed " + Marshal.GetLastWin32Error();
    WaitForSingleObject(pi.hp, 30000); return "launched pid " + pi.pid;
  }
}
'@
$name = 'mg.research.std'
[void][MgStd]::DeleteAppContainerProfile($name)
$sid = [IntPtr]::Zero; $hr = [MgStd]::CreateAppContainerProfile($name, $name, $name, [IntPtr]::Zero, 0, [ref]$sid)
W ("create-profile hr=0x{0:X8}" -f $hr)
if ($hr -ne 0) { [void][MgStd]::DeriveAppContainerSidFromAppContainerName($name, [ref]$sid) }
$str = ''; [void][MgStd]::ConvertSidToStringSid($sid, [ref]$str); W "container-sid=$str"
New-Item -ItemType Directory -Force "$Dir\ac-out", "$Dir\ac-denied" | Out-Null
icacls "$Dir\ac-out" /grant "*${str}:(OI)(CI)M" | Out-Null
$cmd = "C:\Windows\System32\cmd.exe /c ""(echo granted> $Dir\ac-out\ok.txt) 2> $Dir\ac-out\e1.txt & (echo denied> $Dir\ac-denied\no.txt) 2> $Dir\ac-out\e2.txt"""
W ("launch: " + [MgStd]::Launch($sid, $cmd))
[void][MgStd]::DeleteAppContainerProfile($name)
W 'done'

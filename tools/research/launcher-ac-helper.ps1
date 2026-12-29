# Runs as the interactive user (started by the SYSTEM task). Creates the AppContainer process itself with CreateProcessW (the path proven earlier).
param([Parameter(Mandatory)][string]$ArgsFile)
$a = Get-Content $ArgsFile -Raw | ConvertFrom-Json
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class MgACU {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct SI { public int cb; public string r; public string desk; public string title; public int x,y,xs,ys,xc,yc,fill,flags; public short show, cb2; public IntPtr r2, hin, hout, herr; }
  [StructLayout(LayoutKind.Sequential)] public struct SIEX { public SI si; public IntPtr attrs; }
  [StructLayout(LayoutKind.Sequential)] public struct PI { public IntPtr hp, ht; public int pid, tid; }
  [StructLayout(LayoutKind.Sequential)] public struct SECCAP { public IntPtr sid; public IntPtr caps; public uint count; public uint reserved; }
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool ConvertStringSidToSid(string s, out IntPtr sid);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool UpdateProcThreadAttribute(IntPtr l, uint f, IntPtr a, IntPtr v, IntPtr sz, IntPtr pv, IntPtr rs);
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CreateProcessW(string app, string cmd, IntPtr pa, IntPtr ta, bool inh, uint fl, IntPtr env, string cwd, ref SIEX si, out PI pi);
  [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
  public static string Launch(string sidStr, string cmd) {
    IntPtr sid; if (!ConvertStringSidToSid(sidStr, out sid)) return "ConvertStringSidToSid failed " + Marshal.GetLastWin32Error();
    IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
    IntPtr list = Marshal.AllocHGlobal(size);
    if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) return "Init failed " + Marshal.GetLastWin32Error();
    SECCAP sc = new SECCAP(); sc.sid = sid; IntPtr scp = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SECCAP))); Marshal.StructureToPtr(sc, scp, false);
    if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x20009, scp, (IntPtr)Marshal.SizeOf(typeof(SECCAP)), IntPtr.Zero, IntPtr.Zero)) return "Update failed " + Marshal.GetLastWin32Error();
    SIEX si = new SIEX(); si.si.cb = Marshal.SizeOf(typeof(SIEX)); si.attrs = list; PI pi;
    if (!CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x80000, IntPtr.Zero, "C:\\Windows\\System32", ref si, out pi)) return "CreateProcessW failed " + Marshal.GetLastWin32Error();
    WaitForSingleObject(pi.hp, 30000);
    return "helper launched pid " + pi.pid + " session " + System.Diagnostics.Process.GetCurrentProcess().SessionId;
  }
}
'@
$r = try { [MgACU]::Launch($a.Sid, $a.CmdLine) } catch { "exception: $($_.Exception.Message)" }
"user=$env:USERNAME $r" | Out-File ($a.Result + '.helper') -Encoding utf8

# Runs as SYSTEM (scheduled task): launches cmd.exe inside an AppContainer into the interactive user session.
param([Parameter(Mandatory)][string]$ArgsFile)
$a = Get-Content $ArgsFile -Raw | ConvertFrom-Json
$Sid = $a.Sid; $Session = [uint32]$a.Session; $Result = $a.Result; $CmdLine = $a.CmdLine
'started' | Out-File ($Result + '.started') -Encoding utf8
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class MgAC {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct SI { public int cb; public string r; public string desk; public string title; public int x,y,xs,ys,xc,yc,fill,flags; public short show, cb2; public IntPtr r2, hin, hout, herr; }
  [StructLayout(LayoutKind.Sequential)] public struct SIEX { public SI si; public IntPtr attrs; }
  [StructLayout(LayoutKind.Sequential)] public struct PI { public IntPtr hp, ht; public int pid, tid; }
  [StructLayout(LayoutKind.Sequential)] public struct SECCAP { public IntPtr sid; public IntPtr caps; public uint count; public uint reserved; }
  [DllImport("wtsapi32.dll", SetLastError=true)] public static extern bool WTSQueryUserToken(uint s, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool DuplicateTokenEx(IntPtr t, uint a, IntPtr sa, int il, int tt, out IntPtr nt);
  [DllImport("userenv.dll", SetLastError=true)] public static extern bool CreateEnvironmentBlock(out IntPtr e, IntPtr t, bool inh);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool ConvertStringSidToSid(string s, out IntPtr sid);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool UpdateProcThreadAttribute(IntPtr l, uint f, IntPtr a, IntPtr v, IntPtr sz, IntPtr pv, IntPtr rs);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CreateProcessAsUser(IntPtr t, string app, string cmd, IntPtr pa, IntPtr ta, bool inh, uint fl, IntPtr env, string cwd, ref SIEX si, out PI pi);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="CreateProcessAsUserW")] public static extern bool CreateProcessAsUserPlain(IntPtr t, string app, string cmd, IntPtr pa, IntPtr ta, bool inh, uint fl, IntPtr env, string cwd, ref SI si, out PI pi);
  public static string Control(uint session, string cmd) {
    IntPtr tok, dup, env;
    if (!WTSQueryUserToken(session, out tok)) return "ctl WTSQueryUserToken failed " + Marshal.GetLastWin32Error();
    DuplicateTokenEx(tok, 0xF01FF, IntPtr.Zero, 2, 1, out dup); CreateEnvironmentBlock(out env, dup, false);
    SI si = new SI(); si.cb = Marshal.SizeOf(typeof(SI)); si.desk = "winsta0\\default"; PI pi;
    if (!CreateProcessAsUserPlain(dup, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x400, env, null, ref si, out pi)) return "ctl plain CreateProcessAsUser failed " + Marshal.GetLastWin32Error();
    WaitForSingleObject(pi.hp, 15000); return "ctl plain ok pid " + pi.pid;
  }
  [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll")] public static extern bool GetExitCodeProcess(IntPtr h, out uint code);
  public static string Launch(uint session, string sidStr, string cmd) {
    IntPtr tok, dup, env, sid;
    if (!WTSQueryUserToken(session, out tok)) return "WTSQueryUserToken failed " + Marshal.GetLastWin32Error();
    if (!DuplicateTokenEx(tok, 0xF01FF, IntPtr.Zero, 2, 1, out dup)) return "DuplicateTokenEx failed " + Marshal.GetLastWin32Error();
    CreateEnvironmentBlock(out env, dup, false);
    if (!ConvertStringSidToSid(sidStr, out sid)) return "ConvertStringSidToSid failed " + Marshal.GetLastWin32Error();
    IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
    IntPtr list = Marshal.AllocHGlobal(size);
    if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) return "InitializeProcThreadAttributeList failed " + Marshal.GetLastWin32Error();
    SECCAP sc = new SECCAP(); sc.sid = sid; IntPtr scp = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SECCAP))); Marshal.StructureToPtr(sc, scp, false);
    if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x20009, scp, (IntPtr)Marshal.SizeOf(typeof(SECCAP)), IntPtr.Zero, IntPtr.Zero)) return "UpdateProcThreadAttribute failed " + Marshal.GetLastWin32Error();
    SIEX si = new SIEX(); si.si.cb = Marshal.SizeOf(typeof(SIEX)); si.si.desk = "winsta0\\default"; si.attrs = list; PI pi;
    if (!CreateProcessAsUser(dup, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x80400, env, null, ref si, out pi)) return "CreateProcessAsUser failed " + Marshal.GetLastWin32Error();
    uint w = WaitForSingleObject(pi.hp, 30000); uint code; GetExitCodeProcess(pi.hp, out code);
    int psess = System.Diagnostics.Process.GetProcessById(pi.pid).SessionId;
    return "launched pid " + pi.pid + " wait=" + w + " exit=" + code;
  }
}
'@
$ctl = try { [MgAC]::Control($Session, 'C:\Windows\System32\cmd.exe /c exit 0') } catch { "ctl exception: $($_.Exception.Message)" }
$out = try { [MgAC]::Launch($Session, $Sid, $CmdLine) } catch { "exception: $($_.Exception.Message)" }
$helperCmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File ' + (Join-Path $PSScriptRoot 'launcher-ac-helper.ps1') + ' -ArgsFile ' + $ArgsFile
$h = try { [MgAC]::Control($Session, $helperCmd) } catch { "helper launch exception: $($_.Exception.Message)" }
"caller=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) [$ctl] [direct: $out] [helper start: $h]" | Out-File $Result -Encoding utf8

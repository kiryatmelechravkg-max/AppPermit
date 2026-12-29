# Runs as SYSTEM (scheduled task). Starts lt-launcher.ps1 in the interactive user session via WTSQueryUserToken + CreateProcessAsUser (plain, no AC; proven path).
param([Parameter(Mandatory)][string]$ArgsFile)
$a = Get-Content $ArgsFile -Raw | ConvertFrom-Json
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class LtSys {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct SI { public int cb; public string r; public string desk; public string title; public int x,y,xs,ys,xc,yc,fill,flags; public short show, cb2; public IntPtr r2, hin, hout, herr; }
  [StructLayout(LayoutKind.Sequential)] public struct PI { public IntPtr hp, ht; public int pid, tid; }
  [DllImport("wtsapi32.dll", SetLastError=true)] public static extern bool WTSQueryUserToken(uint s, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool DuplicateTokenEx(IntPtr t, uint a, IntPtr sa, int il, int tt, out IntPtr nt);
  [DllImport("userenv.dll", SetLastError=true)] public static extern bool CreateEnvironmentBlock(out IntPtr e, IntPtr t, bool inh);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="CreateProcessAsUserW")] public static extern bool CPAU(IntPtr t, string app, string cmd, IntPtr pa, IntPtr ta, bool inh, uint fl, IntPtr env, string cwd, ref SI si, out PI pi);
  public static string Start(uint session, string cmd) {
    IntPtr tok, dup, env;
    if (!WTSQueryUserToken(session, out tok)) return "WTSQueryUserToken failed " + Marshal.GetLastWin32Error();
    if (!DuplicateTokenEx(tok, 0xF01FF, IntPtr.Zero, 2, 1, out dup)) return "DuplicateTokenEx failed " + Marshal.GetLastWin32Error();
    CreateEnvironmentBlock(out env, dup, false);
    SI si = new SI(); si.cb = Marshal.SizeOf(typeof(SI)); si.desk = "winsta0\\default"; PI pi;
    if (!CPAU(dup, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x400, env, null, ref si, out pi)) return "CreateProcessAsUser failed " + Marshal.GetLastWin32Error();
    return "started pid " + pi.pid;
  }
}
'@
$cmd = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + $a.Launcher + '" -Root "' + $a.Root + '"'
$r = try { [LtSys]::Start([uint32]$a.Session, $cmd) } catch { "exception: $($_.Exception.Message)" }
"systemCaller=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) session=$($a.Session) $r" | Out-File $a.Result -Encoding utf8

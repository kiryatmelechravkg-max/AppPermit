# AppPermit launcher (research build). Runs in the INTERACTIVE USER SESSION (started there by lt-start.ps1 from a SYSTEM task).
# Polls <Root>\req\*.req.json; per request creates a process inside an AppContainer with CreateProcessW + SECURITY_CAPABILITIES,
# waits for it, writes <Root>\resp\<id>.resp.json. Stops when <Root>\stop exists. No system-wide change is made here.
param([Parameter(Mandatory)][string]$Root)
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class LtAC {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct SI { public int cb; public string r; public string desk; public string title; public int x,y,xs,ys,xc,yc,fill,flags; public short show, cb2; public IntPtr r2, hin, hout, herr; }
  [StructLayout(LayoutKind.Sequential)] public struct SIEX { public SI si; public IntPtr attrs; }
  [StructLayout(LayoutKind.Sequential)] public struct PI { public IntPtr hp, ht; public int pid, tid; }
  [StructLayout(LayoutKind.Sequential)] public struct SECCAP { public IntPtr sid; public IntPtr caps; public uint count; public uint reserved; }
  [StructLayout(LayoutKind.Sequential)] public struct SIDATTR { public IntPtr sid; public uint attrs; }
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool ConvertStringSidToSid(string s, out IntPtr sid);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool UpdateProcThreadAttribute(IntPtr l, uint f, IntPtr a, IntPtr v, IntPtr sz, IntPtr pv, IntPtr rs);
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CreateProcessW(string app, string cmd, IntPtr pa, IntPtr ta, bool inh, uint fl, IntPtr env, string cwd, ref SIEX si, out PI pi);
  [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll")] public static extern bool GetExitCodeProcess(IntPtr h, out uint code);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll")] public static extern bool ProcessIdToSessionId(uint pid, out uint sid);
  [StructLayout(LayoutKind.Sequential)] public struct JBASIC { public long pu, pj; public uint flags; public UIntPtr minWs, maxWs; public uint active; public UIntPtr aff; public uint prio, sched; }
  [StructLayout(LayoutKind.Sequential)] public struct JIO { public ulong a, b, c, d, e, f; }
  [StructLayout(LayoutKind.Sequential)] public struct JEXT { public JBASIC b; public JIO io; public UIntPtr pm, jm, pp, pj; }
  [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr CreateJobObjectW(IntPtr a, string n);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetInformationJobObject(IntPtr j, int cls, ref JEXT info, int len);
  [DllImport("kernel32.dll")] public static extern bool TerminateProcess(IntPtr h, uint code);
  [DllImport("kernel32.dll")] public static extern bool TerminateJobObject(IntPtr h, uint code);
  [StructLayout(LayoutKind.Sequential)] public struct SA { public int len; public IntPtr sd; public bool inh; }
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern IntPtr CreateFileW(string f, uint acc, uint share, ref SA sa, uint disp, uint fl, IntPtr t);
  // returns "ok|pid|session|exit|waitResult" or "ERR|<step>|<win32>"
  public static string Launch(string acSid, string[] caps, string cmd, uint waitMs, string stdoutPath, uint extraFlags) { return LaunchEx(acSid, caps, cmd, waitMs, stdoutPath, extraFlags, 0, 0); }
  // opts bits: 1 = restrict inherited handles to the std handles (PROC_THREAD_ATTRIBUTE_HANDLE_LIST); 2 = kill the child when waitMs expires;
  //            4 = put the child in a job (created suspended-free via PROC_THREAD_ATTRIBUTE_JOB_LIST) with KILL_ON_JOB_CLOSE; 8 = also ActiveProcessLimit = jobLimit (blocks child processes)
  public static string LaunchEx(string acSid, string[] caps, string cmd, uint waitMs, string stdoutPath, uint extraFlags, uint opts, uint jobLimit) {
    bool wantAc = (opts & 16) == 0; // opts bit 16 = NO container (plain process via the same code path; for overhead comparison only)
    IntPtr sid = IntPtr.Zero; if (wantAc && !ConvertStringSidToSid(acSid, out sid)) return "ERR|ConvertStringSidToSid|" + Marshal.GetLastWin32Error();
    bool wantHl = (opts & 1) != 0 && !string.IsNullOrEmpty(stdoutPath); bool wantJob = (opts & 12) != 0; int nAttr = 3;
    IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, nAttr, 0, ref size); IntPtr list = Marshal.AllocHGlobal(size);
    if (!InitializeProcThreadAttributeList(list, nAttr, 0, ref size)) return "ERR|InitList|" + Marshal.GetLastWin32Error();
    if (wantAc) {
    SECCAP sc = new SECCAP(); sc.sid = sid;
    if (caps != null && caps.Length > 0) {
      int sz = Marshal.SizeOf(typeof(SIDATTR)); IntPtr arr = Marshal.AllocHGlobal(sz * caps.Length);
      for (int i = 0; i < caps.Length; i++) { IntPtr cs; if (!ConvertStringSidToSid(caps[i], out cs)) return "ERR|CapSid " + caps[i] + "|" + Marshal.GetLastWin32Error(); SIDATTR a = new SIDATTR(); a.sid = cs; a.attrs = 4; Marshal.StructureToPtr(a, arr + i * sz, false); }
      sc.caps = arr; sc.count = (uint)caps.Length;
    }
    IntPtr scp = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SECCAP))); Marshal.StructureToPtr(sc, scp, false);
    if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x20009, scp, (IntPtr)Marshal.SizeOf(typeof(SECCAP)), IntPtr.Zero, IntPtr.Zero)) return "ERR|UpdateAttr|" + Marshal.GetLastWin32Error();
    }
    SIEX si = new SIEX(); si.si.cb = Marshal.SizeOf(typeof(SIEX)); si.attrs = list; PI pi; bool inh = false; IntPtr hO = IntPtr.Zero, hI = IntPtr.Zero;
    if (!string.IsNullOrEmpty(stdoutPath)) {
      SA sa = new SA(); sa.len = Marshal.SizeOf(typeof(SA)); sa.inh = true;
      hO = CreateFileW(stdoutPath, 0x40000000, 3, ref sa, 2, 0x80, IntPtr.Zero); if (hO == (IntPtr)(-1)) return "ERR|CreateFile stdout|" + Marshal.GetLastWin32Error();
      hI = CreateFileW("NUL", 0x80000000, 3, ref sa, 3, 0x80, IntPtr.Zero);
      si.si.flags = 0x100; si.si.hin = hI; si.si.hout = hO; si.si.herr = hO; inh = true;
    }
    IntPtr hJob = IntPtr.Zero;
    if (wantHl) {
      IntPtr hl = Marshal.AllocHGlobal(IntPtr.Size * 2); Marshal.WriteIntPtr(hl, 0, hI); Marshal.WriteIntPtr(hl, IntPtr.Size, hO);
      if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x20002, hl, (IntPtr)(IntPtr.Size * 2), IntPtr.Zero, IntPtr.Zero)) return "ERR|UpdateAttr handle list|" + Marshal.GetLastWin32Error();
    }
    if (wantJob) {
      hJob = CreateJobObjectW(IntPtr.Zero, null); if (hJob == IntPtr.Zero) return "ERR|CreateJob|" + Marshal.GetLastWin32Error();
      JEXT e = new JEXT(); e.b.flags = ((opts & 4) != 0 ? 0x2000u : 0u) | ((opts & 8) != 0 ? 0x8u : 0u); e.b.active = jobLimit;
      if (!SetInformationJobObject(hJob, 9, ref e, Marshal.SizeOf(typeof(JEXT)))) return "ERR|SetJob|" + Marshal.GetLastWin32Error();
      IntPtr jl = Marshal.AllocHGlobal(IntPtr.Size); Marshal.WriteIntPtr(jl, hJob);
      if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x2000D, jl, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) return "ERR|UpdateAttr job list|" + Marshal.GetLastWin32Error();
    }
    if (!CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, inh, 0x80000 | extraFlags, IntPtr.Zero, "C:\\Windows\\System32", ref si, out pi)) return "ERR|CreateProcessW|" + Marshal.GetLastWin32Error();
    if (hO != IntPtr.Zero) { CloseHandle(hO); CloseHandle(hI); }
    uint ps; ProcessIdToSessionId((uint)pi.pid, out ps);
    uint w = WaitForSingleObject(pi.hp, waitMs); uint code = 0xFFFFFFFF; if (w == 0) GetExitCodeProcess(pi.hp, out code);
    string killed = "0";
    if (w != 0 && (opts & 2) != 0) { if (hJob != IntPtr.Zero) TerminateJobObject(hJob, 1); else TerminateProcess(pi.hp, 1); WaitForSingleObject(pi.hp, 5000); killed = "1"; }
    CloseHandle(pi.hp); CloseHandle(pi.ht); if (hJob != IntPtr.Zero) CloseHandle(hJob);
    return "ok|" + pi.pid + "|" + ps + "|" + code + "|" + w + "|" + killed;
  }
}
'@
$me = Get-Process -Id $PID
"started pid=$PID user=$env:USERDOMAIN\$env:USERNAME session=$($me.SessionId) interactive=$([Environment]::UserInteractive)" | Out-File "$Root\launcher.started" -Encoding utf8
while (-not (Test-Path "$Root\stop")) {
  foreach ($f in Get-ChildItem "$Root\req" -Filter *.req.json -ErrorAction SilentlyContinue) {
    $r = Get-Content $f.FullName -Raw | ConvertFrom-Json; Remove-Item $f.FullName -Force
    $t0 = [DateTime]::UtcNow
    if ($r.mgRoots) { $env:MG_TEST_ROOTS = [string]$r.mgRoots }  # test-tool guard roots; the child inherits the launcher environment
    $res = try { [LtAC]::LaunchEx($r.sid, @($r.caps), $r.cmd, [uint32]$r.waitMs, [string]$r.stdout, [uint32]$r.flags, [uint32]$r.opts, [uint32]$r.jobLimit) } catch { "ERR|exception|" + $_.Exception.Message }
    $p = $res -split '\|'
    $o = [ordered]@{ id = $r.id; raw = $res; startedUtc = $t0.ToString('o'); endedUtc = [DateTime]::UtcNow.ToString('o')
      launcherPid = $PID; launcherUser = "$env:USERDOMAIN\$env:USERNAME"; launcherSession = $me.SessionId; launcherInteractive = [Environment]::UserInteractive }
    if ($p[0] -eq 'ok') { $o.ok = $true; $o.childPid = [int]$p[1]; $o.childSession = [int]$p[2]; $o.exitCode = [uint32]$p[3]; $o.waitResult = [int]$p[4]; $o.killedOnTimeout = ($p[5] -eq "1") } else { $o.ok = $false; $o.step = $p[1]; $o.win32 = $p[2] }
    ($o | ConvertTo-Json) | Out-File "$Root\resp\$($r.id).tmp" -Encoding utf8; Move-Item "$Root\resp\$($r.id).tmp" "$Root\resp\$($r.id).resp.json" -Force
  }
  Start-Sleep -Milliseconds 100
}
'stopped' | Out-File "$Root\launcher.stopped" -Encoding utf8

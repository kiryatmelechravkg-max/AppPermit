// Research tool (launcher-tcp task): dumps the current process token as one JSON document on stdout.
// Read-only: no system change. Fields: user, session, integrity, elevation, AppContainer flag/SID/number, capabilities, groups, parent pid.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;

internal static class P
{
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr t, int cls, IntPtr buf, int len, out int ret);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool ConvertSidToStringSid(IntPtr sid, out IntPtr s);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr h);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr h, int cls, ref PBI pbi, int len, out int ret);
    [StructLayout(LayoutKind.Sequential)] struct PBI { public IntPtr r1, peb, r2a, r2b, pid, parent; }

    static string SidStr(IntPtr sid) { if (!ConvertSidToStringSid(sid, out var s)) return "?"; var r = Marshal.PtrToStringUni(s)!; LocalFree(s); return r; }

    static IntPtr Info(IntPtr tok, int cls)
    {
        GetTokenInformation(tok, cls, IntPtr.Zero, 0, out var need);
        if (need == 0) return IntPtr.Zero;
        var buf = Marshal.AllocHGlobal(need);
        if (!GetTokenInformation(tok, cls, buf, need, out _)) { Marshal.FreeHGlobal(buf); return IntPtr.Zero; }
        return buf;
    }

    static uint Dword(IntPtr tok, int cls) { var b = Info(tok, cls); if (b == IntPtr.Zero) return uint.MaxValue; var v = (uint)Marshal.ReadInt32(b); Marshal.FreeHGlobal(b); return v; }

    static List<object> Groups(IntPtr tok, int cls)
    {
        var l = new List<object>(); var b = Info(tok, cls); if (b == IntPtr.Zero) return l;
        int n = Marshal.ReadInt32(b); var off = IntPtr.Size; // SID_AND_ATTRIBUTES array follows the count (pointer-aligned)
        for (int i = 0; i < n; i++)
        {
            var e = b + off + i * (IntPtr.Size * 2);
            l.Add(new { sid = SidStr(Marshal.ReadIntPtr(e)), attrs = "0x" + Marshal.ReadInt32(e + IntPtr.Size).ToString("X") });
        }
        Marshal.FreeHGlobal(b); return l;
    }

    static int Main()
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x8 /*TOKEN_QUERY*/, out var tok)) { Console.WriteLine(JsonSerializer.Serialize(new { ok = false, error = Marshal.GetLastWin32Error() })); return 1; }
        string? user = null, ac = null, integ = null;
        var u = Info(tok, 1); if (u != IntPtr.Zero) { user = SidStr(Marshal.ReadIntPtr(u)); Marshal.FreeHGlobal(u); }
        var a = Info(tok, 31); if (a != IntPtr.Zero) { var p = Marshal.ReadIntPtr(a); ac = p == IntPtr.Zero ? null : SidStr(p); Marshal.FreeHGlobal(a); }
        var m = Info(tok, 25); if (m != IntPtr.Zero) { var s = SidStr(Marshal.ReadIntPtr(m)); integ = s; Marshal.FreeHGlobal(m); }
        var pbi = new PBI(); NtQueryInformationProcess(GetCurrentProcess(), 0, ref pbi, Marshal.SizeOf<PBI>(), out _);
        var doc = new
        {
            ok = true,
            pid = Environment.ProcessId,
            parentPid = (long)pbi.parent,
            image = Environment.ProcessPath,
            userName = Environment.UserName,
            userInteractive = Environment.UserInteractive,
            userSid = user,
            tokenSessionId = Dword(tok, 12),
            processSessionId = Process.GetCurrentProcess().SessionId,
            tokenType = Dword(tok, 8),             // 1 primary, 2 impersonation
            elevated = Dword(tok, 20),             // TokenElevation
            isAppContainer = Dword(tok, 29),       // TokenIsAppContainer
            appContainerSid = ac,
            appContainerNumber = Dword(tok, 32),
            integritySid = integ,
            capabilities = Groups(tok, 30),
            groups = Groups(tok, 2),
        };
        Console.WriteLine(JsonSerializer.Serialize(doc, new JsonSerializerOptions { WriteIndented = false }));
        CloseHandle(tok); return 0;
    }
}

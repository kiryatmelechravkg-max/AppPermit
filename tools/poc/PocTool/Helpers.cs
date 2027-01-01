using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace AppPermit.Poc;

record ClipRes(bool ok, bool opened, bool avail, int err, string? text, int attempts);

class JobSpec { public uint ui; public uint flags; public uint activeLimit; }
class JobRes { public IntPtr h; public bool uiOk = true, limOk; public int uiErr, limErr; public uint readUi; public uint readFlags; }

class Running
{
    public IntPtr hProc, hThread, hJob; public int pid; public string outFile = ""; public int createErr, assignErr; public bool assigned;
    public long createdTicks, assignedTicks; public JobRes? job;
    public bool WaitExit(int ms) => N.WaitForSingleObject(hProc, (uint)ms) == 0;
    public int ExitCode() { N.GetExitCodeProcess(hProc, out var c); return unchecked((int)c); }
    public JsonNode? Out() { try { return File.Exists(outFile) ? JsonNode.Parse(File.ReadAllText(outFile)) : null; } catch { return null; } }
    public bool WaitOutFile(int ms) { var sw = Stopwatch.StartNew(); while (sw.ElapsedMilliseconds < ms) { if (File.Exists(outFile) && new FileInfo(outFile).Length > 0) { Thread.Sleep(30); return true; } Thread.Sleep(20); } return false; }
    public void Kill() { try { if (hJob != IntPtr.Zero) N.TerminateJobObject(hJob, 1); } catch { } try { N.TerminateProcess(hProc, 1); } catch { } }
    public void Dispose() { Kill(); if (hJob != IntPtr.Zero) { N.CloseHandle(hJob); hJob = IntPtr.Zero; } if (hThread != IntPtr.Zero) { N.CloseHandle(hThread); hThread = IntPtr.Zero; } if (hProc != IntPtr.Zero) { N.CloseHandle(hProc); hProc = IntPtr.Zero; } }
}

static class H
{
    public static string Self = Environment.ProcessPath ?? "PocTool.exe";
    public static string Report = "", Work = "";
    static int seq;
    public static long Now() => DateTime.UtcNow.Ticks;
    public static double Ms(long ticks) => ticks / 10000.0;

    public static void Init(Dictionary<string, string> o, string sub)
    {
        var od = o.TryGetValue("outdir", out var d) ? d : Path.Combine(Path.GetTempPath(), "poc-out");
        Directory.CreateDirectory(od); Report = Path.Combine(od, sub + "-report.txt"); File.WriteAllText(Report, "");
        Work = Path.Combine(Path.GetTempPath(), "poc-work-" + sub); if (Directory.Exists(Work)) try { Directory.Delete(Work, true); } catch { }
        Directory.CreateDirectory(Work);
    }
    public static void Say(string id, string status, string detail)
    {
        var l = $"poc | {id} | {status} | {detail}"; Console.WriteLine(l); if (Report.Length > 0) File.AppendAllText(Report, l + Environment.NewLine);
    }
    public static string Err(int e) => $"{e} ({new System.ComponentModel.Win32Exception(e).Message})";
    public static Dictionary<string, string> Opts(string[] a, int from)
    {
        var d = new Dictionary<string, string>();
        for (int i = from; i < a.Length; i++) if (a[i].StartsWith("--")) { var k = a[i][2..]; d[k] = (i + 1 < a.Length && !a[i + 1].StartsWith("--")) ? a[++i] : "true"; }
        return d;
    }
    public static void WriteOut(Dictionary<string, string> o, object v)
    {
        var json = JsonSerializer.Serialize(v);
        if (o.TryGetValue("out", out var f)) { var tmp = f + ".tmp"; File.WriteAllText(tmp, json); File.Move(tmp, f, true); } else Console.WriteLine(json);
    }
    public static string? Str(JsonNode? n, string k) { try { return n?[k]?.ToString(); } catch { return null; } }
    public static bool Bool(JsonNode? n, string k) { try { return n?[k]?.GetValue<bool>() ?? false; } catch { return false; } }
    public static long Lng(JsonNode? n, string k) { try { return n?[k]?.GetValue<long>() ?? 0; } catch { return 0; } }

    // ---------------- clipboard (Win32 API)
    public static ClipRes ClipGet(int retries = 15)
    {
        int err = 0;
        for (int i = 0; i < retries; i++)
        {
            if (N.OpenClipboard(IntPtr.Zero))
            {
                try
                {
                    bool avail = N.IsClipboardFormatAvailable(13);
                    var h = N.GetClipboardData(13);
                    if (h == IntPtr.Zero) return new ClipRes(false, true, avail, Marshal.GetLastWin32Error(), null, i + 1);
                    var p = N.GlobalLock(h); var s = Marshal.PtrToStringUni(p) ?? ""; N.GlobalUnlock(h);
                    return new ClipRes(true, true, avail, 0, s, i + 1);
                }
                finally { N.CloseClipboard(); }
            }
            err = Marshal.GetLastWin32Error(); if (i + 1 < retries) Thread.Sleep(30);
        }
        return new ClipRes(false, false, false, err, null, retries);
    }
    public static ClipRes ClipSet(string text, int retries = 15)
    {
        var hw = N.CreateWindowExW(0, "STATIC", "poc", 0, 0, 0, 0, 0, new IntPtr(-3), IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); // message-only owner window
        int err = 0;
        try
        {
            for (int i = 0; i < retries; i++)
            {
                if (N.OpenClipboard(hw))
                {
                    try
                    {
                        if (!N.EmptyClipboard()) return new ClipRes(false, true, false, Marshal.GetLastWin32Error(), "empty-failed", i + 1);
                        int len = text.Length; var mem = N.GlobalAlloc(2, (UIntPtr)((len + 1) * 2)); var p = N.GlobalLock(mem);
                        Marshal.Copy(text.ToCharArray(), 0, p, len); Marshal.WriteInt16(p, len * 2, 0); N.GlobalUnlock(mem);
                        if (N.SetClipboardData(13, mem) == IntPtr.Zero) { int e = Marshal.GetLastWin32Error(); N.GlobalFree(mem); return new ClipRes(false, true, false, e, "set-failed", i + 1); }
                        return new ClipRes(true, true, true, 0, null, i + 1);
                    }
                    finally { N.CloseClipboard(); }
                }
                err = Marshal.GetLastWin32Error(); if (i + 1 < retries) Thread.Sleep(30);
            }
            return new ClipRes(false, false, false, err, "open-failed", retries);
        }
        finally { if (hw != IntPtr.Zero) N.DestroyWindow(hw); }
    }
    public static bool SetCanary(string canary) { var r = ClipSet(canary); if (!r.ok) return false; var g = ClipGet(); return g.ok && g.text == canary; }

    // ---------------- process / job
    public static Running? Create(string cmdline, uint flags, out int err)
    {
        var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>() };
        var sb = new StringBuilder(cmdline);
        if (!N.CreateProcessW(null, sb, IntPtr.Zero, IntPtr.Zero, false, flags, IntPtr.Zero, null, ref si, out var pi)) { err = Marshal.GetLastWin32Error(); return null; }
        err = 0; return new Running { hProc = pi.hProcess, hThread = pi.hThread, pid = pi.dwProcessId, createdTicks = Now() };
    }
    public static JobRes MakeJob(JobSpec s)
    {
        var r = new JobRes { h = N.CreateJobObjectW(IntPtr.Zero, null) };
        if (s.ui != 0) { var u = new JOB_UI { UIRestrictionsClass = s.ui }; r.uiOk = N.SetInformationJobObject(r.h, 4, ref u, Marshal.SizeOf<JOB_UI>()); if (!r.uiOk) r.uiErr = Marshal.GetLastWin32Error(); }
        var x = new JOB_EXT_LIMIT(); x.Basic.LimitFlags = s.flags | N.LIM_KILL_ON_CLOSE | (s.activeLimit > 0 ? N.LIM_ACTIVE : 0); x.Basic.ActiveProcessLimit = s.activeLimit;
        r.limOk = N.SetInformationJobObject(r.h, 9, ref x, Marshal.SizeOf<JOB_EXT_LIMIT>()); if (!r.limOk) r.limErr = Marshal.GetLastWin32Error();
        var q = new JOB_UI(); N.QueryInformationJobObject(r.h, 4, ref q, Marshal.SizeOf<JOB_UI>(), out _); r.readUi = q.UIRestrictionsClass;
        var q2 = new JOB_EXT_LIMIT(); N.QueryInformationJobObject(r.h, 9, ref q2, Marshal.SizeOf<JOB_EXT_LIMIT>(), out _); r.readFlags = q2.Basic.LimitFlags;
        return r;
    }
    public static bool Assign(IntPtr job, IntPtr proc, out int err) { bool ok = N.AssignProcessToJobObject(job, proc); err = ok ? 0 : Marshal.GetLastWin32Error(); return ok; }
    public static bool InJob(int pid, IntPtr job, out int err)
    {
        var h = N.OpenProcess(N.PROC_QUERY_LIMITED, false, pid); if (h == IntPtr.Zero) { err = Marshal.GetLastWin32Error(); return false; }
        try { err = 0; return N.IsProcessInJob(h, job, out var r) && r; } finally { N.CloseHandle(h); }
    }
    public static bool SelfInAnyJob() { N.IsProcessInJob(N.GetCurrentProcess(), IntPtr.Zero, out var r); return r; }
    public static string NewOutFor(Dictionary<string, string> o) => (o.TryGetValue("out", out var f) ? f : Path.GetTempFileName()) + ".sub";
    public static string NewOut() => Path.Combine(Work, $"o{++seq}.json");

    /// Start a PocTool command. js==null: ordinary process, no job. Otherwise job is created first; suspended=true -> assign before resume (method B), false -> assign after start (method A).
    public static Running Start(JobSpec? js, string args, bool suspended = true, int assignDelayMs = -1, string? exe = null)
    {
        var rn = new Running { outFile = NewOut() };
        var cmd = $"\"{exe ?? Self}\" {args} --out \"{rn.outFile}\"";
        JobRes? jr = js != null ? MakeJob(js) : null;
        var c = Create(cmd, (js != null && suspended ? N.CREATE_SUSPENDED : 0) | N.CREATE_NO_WINDOW, out var ce);
        if (c == null) { rn.createErr = ce; rn.job = jr; if (jr != null) rn.hJob = jr.h; return rn; }
        c.outFile = rn.outFile; c.job = jr; c.hJob = jr?.h ?? IntPtr.Zero;
        if (jr != null)
        {
            if (assignDelayMs > 0) Thread.Sleep(assignDelayMs);
            c.assigned = Assign(jr.h, c.hProc, out var ae); c.assignErr = ae; c.assignedTicks = Now();
        }
        if (jr != null && suspended) N.ResumeThread(c.hThread);
        return c;
    }
    public static (Running r, JsonNode? j) RunWait(JobSpec? js, string args, bool suspended = true, int timeoutMs = 40000)
    {
        var r = Start(js, args, suspended);
        if (r.hProc != IntPtr.Zero) { if (!r.WaitExit(timeoutMs)) r.Kill(); }
        return (r, r.Out());
    }
    public static string Pct(List<double> v)
    {
        if (v.Count == 0) return "n=0"; var s = v.OrderBy(x => x).ToList();
        double P(double p) => s[Math.Min(s.Count - 1, (int)Math.Floor(p * (s.Count - 1) + 0.5))];
        return $"n={s.Count} min={s[0]:F1} p50={P(.5):F1} p95={P(.95):F1} max={s[^1]:F1} ms";
    }
    public static string OsLine()
    {
        var v = Environment.OSVersion.Version; N.ProcessIdToSessionId(Environment.ProcessId, out var ses);
        return $"os={Environment.OSVersion.VersionString} build={v.Build} session={ses} user={Environment.UserName} inJobAtStart={SelfInAnyJob()}";
    }
}

// Phase 5b POC: a REAL Windows service (LocalSystem) with a named-pipe control channel, and a tiny client.
// Purpose: prove the privilege split (unprivileged UI -> privileged engine) is possible and what it takes:
//   - any local authenticated user may connect and ask ping/status; only an ELEVATED administrator may change rules,
//   - the service decides from the token of the caller (impersonation on the pipe), never from what the request says,
//   - input is validated (size, JSON, path allow-list), bad input never kills the service,
//   - the enforcement a rule creates is tied to the service's lifetime through a job object (service killed -> rule gone).
// The rule is applied by starting `MgWfp hold-block` (the already-proven dynamic BLOCK filter) as a child in a kill-on-close job.
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

const string PipeName = "AppPermitPoc";
if (args.Length > 0 && args[0] == "client") return Client.Run(args.Skip(1).ToArray(), PipeName);

var b = Host.CreateApplicationBuilder(args);
b.Services.AddWindowsService(o => o.ServiceName = "AppPermitPoc");
b.Services.AddHostedService<Worker>();
b.Build().Run();
return 0;

static class Trust
{
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint pid);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] static extern bool ProcessIdToSessionId(uint pid, out uint session);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)] static extern Microsoft.Win32.SafeHandles.SafePipeHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)] static extern bool WaitNamedPipeW(string name, uint ms);
    public static NamedPipeClientStream Open(string pipe)
    {
        var name = @"\\.\pipe\" + pipe; var sw = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            // 0x1 FILE_READ_DATA | 0x2 FILE_WRITE_DATA | 0x100000 SYNCHRONIZE ; flags: SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION
            var h = CreateFileW(name, 0x100003, 0, IntPtr.Zero, 3, 0x110000, IntPtr.Zero);
            if (!h.IsInvalid) return new NamedPipeClientStream(PipeDirection.InOut, false, true, h);
            var err = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            if ((err == 231 || err == 2) && sw.ElapsedMilliseconds < 5000) { WaitNamedPipeW(name, 500); Thread.Sleep(50); continue; }  // 231 = all instances busy
            throw new System.ComponentModel.Win32Exception(err);
        }
    }
    // Returns null when the pipe server looks like the real service, otherwise the reason it is rejected.
    // Rule: services run in session 0; a standard user cannot place a process there.
    public static string? Verify(NamedPipeClientStream c)
    {
        if (!GetNamedPipeServerProcessId(c.SafePipeHandle.DangerousGetHandle(), out var pid)) return "cannot get server pid";
        int sess; try { sess = System.Diagnostics.Process.GetProcessById((int)pid).SessionId; } catch (Exception e) { return "cannot get server session: " + e.GetType().Name; }  // uses the system process list, needs no handle on the (SYSTEM) server
        if (sess != 0) return $"server pid {pid} runs in session {sess}, not the services session";
        return null;
    }
}

static class Client
{
    public static int Run(string[] a, string pipe)
    {
        try
        {
            // Open with explicit access ReadData|WriteData|Synchronize (no AppendData = CreatePipeInstance, which the service DACL does not grant to users).
            using var c = Trust.Open(pipe);
            var vr = Trust.Verify(c);
            if (vr != null) { Console.WriteLine("{\"clientError\":\"untrusted server: " + vr.Replace("\\", "/").Replace("\"", "'") + "\"}"); return 3; }
            var req = a.Length > 0 ? a[0] : "{\"op\":\"ping\"}";
            if (req.StartsWith("@")) req = File.ReadAllText(req.Substring(1));
            var bytes = Encoding.UTF8.GetBytes(req + (req.EndsWith("\n") ? "" : "\n"));
            c.Write(bytes, 0, bytes.Length); c.Flush();
            var sb = new StringBuilder(); var buf = new byte[1024]; int n;
            while ((n = c.Read(buf, 0, buf.Length)) > 0) { sb.Append(Encoding.UTF8.GetString(buf, 0, n)); if (sb.ToString().Contains('\n')) break; }
            Console.WriteLine(sb.ToString().Trim()); return 0;
        }
        catch (Exception e) { Console.WriteLine("{\"clientError\":\"" + (e.GetType().Name + ": " + e.Message).Replace("\\", "/").Replace("\"", "'") + "\"}"); return 1; }
    }
}

sealed class Worker : BackgroundService
{
    const int MaxRequest = 4096;
    string? _wfpExe; string _allowedPrefix = @"C:\mg-test-wfp-";
    System.Diagnostics.Process? _rule; string? _ruleDesc; IntPtr _job;
    readonly object _lock = new();
    static string LogPath => Path.Combine(AppContext.BaseDirectory, "mgsvc.log");
    static void Log(string s) { try { File.AppendAllText(LogPath, $"{DateTime.UtcNow:O} {s}\n"); } catch { } }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try { var cfg = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "mgsvc.json"))); _wfpExe = cfg.RootElement.GetProperty("wfpExe").GetString(); } catch (Exception e) { Log("config: " + e.Message); }
        Log($"service started as {WindowsIdentity.GetCurrent().Name}; wfpExe={_wfpExe}");
        var tasks = new List<Task>(); bool first = true; var lastCreateErr = DateTime.MinValue;
        while (!ct.IsCancellationRequested)
        {
            var ps = new PipeSecurity();
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize, AccessControlType.Allow)  /* no CreateNewInstance (= AppendData): standard users must not add pipe instances */);
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny)); // no remote clients
            NamedPipeServerStream s;
            try
            {
                var opts = PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None);
                s = NamedPipeServerStreamAcl.Create("AppPermitPoc", PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, opts, 4096, 4096, ps);
                first = false;
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                // name taken (squatter) or instance limit reached: never exit, back off and retry
                if (DateTime.UtcNow - lastCreateErr > TimeSpan.FromSeconds(30)) { Log("pipe create failed: " + e.GetType().Name + ": " + e.Message); lastCreateErr = DateTime.UtcNow; }
                try { await Task.Delay(1000, ct); } catch { break; }
                continue;
            }
            try { await s.WaitForConnectionAsync(ct); } catch { s.Dispose(); break; }
            tasks.Add(Task.Run(() => Handle(s)));
            tasks.RemoveAll(t => t.IsCompleted);
        }
        Cleanup();
    }

    void Cleanup() { lock (_lock) { try { if (_rule != null && !_rule.HasExited) _rule.Kill(true); } catch { } _rule = null; _ruleDesc = null; } }

    void Handle(NamedPipeServerStream s)
    {
        using (s)
        {
            string reply;
            try
            {
                var buf = new byte[MaxRequest + 1]; int len = 0; bool nl = false;
                var sw = System.Diagnostics.Stopwatch.StartNew();
                while (len < buf.Length && !nl && sw.ElapsedMilliseconds < 5000)
                {
                    var rd = s.ReadAsync(buf, len, buf.Length - len); if (!rd.Wait(3000)) break; int n = rd.Result; if (n <= 0) break;
                    for (int i = 0; i < n; i++) if (buf[len + i] == (byte)'\n') nl = true; len += n;
                }
                if (len > MaxRequest) { reply = Err("request too large"); }
                else if (len == 0) { reply = Err("empty request"); }
                else
                {
                    string who = "?", sid = "?"; bool admin = false;
                    s.RunAsClient(() => { using var id = WindowsIdentity.GetCurrent(); who = id.Name; sid = id.User?.Value ?? "?"; admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); });
                    reply = Dispatch(Encoding.UTF8.GetString(buf, 0, len).Trim(), who, sid, admin);
                }
            }
            catch (Exception e) { Log("handler: " + e); reply = Err("internal error"); }
            try { var o = Encoding.UTF8.GetBytes(reply + "\n"); s.Write(o, 0, o.Length); s.Flush(); } catch { }
        }
    }

    // Minimal JSON writer: avoids System.Text.Json serializer (its encoder dependency failed to load in the service host).
    static string Q(string? v) { if (v == null) return "null"; var sb = new StringBuilder("\""); foreach (var c in v) { if (c == '"' || c == '\\') sb.Append('\\').Append(c); else if (c < 0x20 || c > 0x7e) sb.Append("\\u").Append(((int)c).ToString("x4")); else sb.Append(c); } return sb.Append('"').ToString(); }
    static string B(bool v) => v ? "true" : "false";
    static string Err(string m) => "{\"ok\":false,\"error\":" + Q(m) + "}";

    string Dispatch(string json, string who, string sid, bool admin)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 }); } catch { Log($"bad json from {who}"); return Err("malformed json"); }
        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("op", out var opEl) || opEl.ValueKind != JsonValueKind.String) return Err("missing op");
            var op = opEl.GetString();
            switch (op)
            {
                case "gc": if (!admin) return Err("not authorized"); GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect(); return "{\"ok\":true}"; // diagnostic: separates finalizer-pending handles from real leaks
                case "ping": { using var me = WindowsIdentity.GetCurrent(); return "{\"ok\":true,\"who\":" + Q(who) + ",\"sid\":" + Q(sid) + ",\"elevatedAdmin\":" + B(admin) + ",\"service\":" + Q(me.Name) + "}"; }
                case "status": lock (_lock) return "{\"ok\":true,\"ruleActive\":" + B(_rule != null && !_rule.HasExited) + ",\"rule\":" + Q(_ruleDesc) + "}";
                case "set-rule":
                case "remove-rule":
                    if (!admin) { Log($"DENIED {op} from {who} ({sid})"); return Err("not authorized: elevated administrator required"); }
                    return op == "set-rule" ? SetRule(doc.RootElement, who) : RemoveRule(who);
                default: return Err("unknown op");
            }
        }
    }

    string SetRule(JsonElement e, string who)
    {
        if (!e.TryGetProperty("exe", out var x) || x.ValueKind != JsonValueKind.String || !e.TryGetProperty("port", out var p) || p.ValueKind != JsonValueKind.Number || !p.TryGetInt32(out var port)) return Err("exe (string) and port (number) required");
        var exe = x.GetString()!;
        if (port < 1 || port > 65535) return Err("port out of range");
        if (exe.Length > 260 || exe.IndexOfAny(Path.GetInvalidPathChars()) >= 0 || !Path.IsPathFullyQualified(exe) || exe.StartsWith(@"\\")) return Err("exe must be a local absolute path");
        if (!string.Equals(Path.GetFullPath(exe), exe, StringComparison.OrdinalIgnoreCase)) return Err("exe must be canonical (no .. or alternate forms)");
        if (!exe.StartsWith(_allowedPrefix, StringComparison.OrdinalIgnoreCase) || !exe.EndsWith("ProbeApp.exe", StringComparison.OrdinalIgnoreCase)) return Err("exe is outside the POC allow-list");
        if (!File.Exists(exe)) return Err("exe not found");
        if (_wfpExe == null || !File.Exists(_wfpExe)) return Err("engine helper missing");
        lock (_lock)
        {
            if (_rule != null && !_rule.HasExited) return Err("a rule is already active (POC supports one)");
            if (_job == IntPtr.Zero) _job = Job.Create();
            var psi = new System.Diagnostics.ProcessStartInfo(_wfpExe, $"hold-block \"{exe}\" {port}") { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true };
            var pr = System.Diagnostics.Process.Start(psi)!; Job.Assign(_job, pr);
            var rd = pr.StandardOutput.ReadLineAsync(); if (!rd.Wait(20000) || rd.Result == null || !rd.Result.StartsWith("READY")) { try { pr.Kill(true); } catch { } return Err("engine did not confirm the rule"); }
            _rule = pr; _ruleDesc = $"block {exe} -> 127.0.0.1:{port}"; Log($"rule set by {who}: {_ruleDesc}; engine {rd.Result}");
            return "{\"ok\":true,\"rule\":" + Q(_ruleDesc) + ",\"engine\":" + Q(rd.Result) + "}";
        }
    }

    string RemoveRule(string who) { lock (_lock) { if (_rule == null) return Err("no rule"); try { _rule.Kill(true); _rule.WaitForExit(10000); } catch { } _rule = null; Log($"rule removed by {who}"); return "{\"ok\":true}"; } }
}

static class Job
{
    [StructLayout(LayoutKind.Sequential)] struct Basic { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinWs, MaxWs; public uint Active; public UIntPtr Affinity; public uint Prio, Sched; }
    [StructLayout(LayoutKind.Sequential)] struct IoCounters { public ulong a, b, c, d, e, f; }
    [StructLayout(LayoutKind.Sequential)] struct Ext { public Basic B; public IoCounters Io; public UIntPtr ProcMem, JobMem, PeakProc, PeakJob; }
    [DllImport("kernel32.dll")] static extern IntPtr CreateJobObjectW(IntPtr a, string? n);
    [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr j, int cls, ref Ext info, int len);
    [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);
    public static IntPtr Create()
    {
        var j = CreateJobObjectW(IntPtr.Zero, null); var e = new Ext(); e.B.LimitFlags = 0x2000; // KILL_ON_JOB_CLOSE
        if (!SetInformationJobObject(j, 9, ref e, Marshal.SizeOf<Ext>())) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); return j;
    }
    public static void Assign(IntPtr j, System.Diagnostics.Process p) { if (!AssignProcessToJobObject(j, p.Handle)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); }
}

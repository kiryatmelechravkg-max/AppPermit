using System.Diagnostics;
using System.Management;
using System.Text.Json.Nodes;

namespace AppPermit.Poc;

/// PoC-2: exposure window when a process is assigned to a Job after creation (A) vs. created suspended and assigned before it runs (B).
static class Poc2
{
    class Det { public int pid; public long detect, assign; public bool assigned; public int err; public readonly ManualResetEventSlim ev = new(false); }
    record Trial(bool exposed, bool okAfterAssign, bool assignedOk, double assignLatMs, double firstActionMs, double detectMs, bool hadOk);

    static string canary = "";
    static string childExe = "";
    static readonly JobSpec RW = new() { ui = N.UI_READCLIP | N.UI_WRITECLIP };

    static Trial Eval(Running r, JsonNode? j, long assignTicks, long detectTicks = 0)
    {
        long firstOkEnd = H.Lng(j, "firstOkEnd"), lastOkStart = H.Lng(j, "lastOkStart"), first = H.Lng(j, "first");
        bool exposed = firstOkEnd > 0 && assignTicks > 0 && firstOkEnd < assignTicks;
        bool after = lastOkStart > 0 && assignTicks > 0 && lastOkStart > assignTicks;
        return new Trial(exposed, after, r.assigned, assignTicks > 0 ? H.Ms(assignTicks - r.createdTicks) : -1, first > 0 ? H.Ms(first - r.createdTicks) : -1, detectTicks > 0 ? H.Ms(detectTicks - r.createdTicks) : -1, firstOkEnd > 0);
    }
    static Trial Direct(bool suspended, int delay, int childMs)
    {
        var r = H.Start(RW, $"race-child --canary {canary} --ms {childMs}", suspended, delay, childExe);
        if (r.hProc == IntPtr.Zero) { r.Dispose(); return new Trial(false, false, false, -1, -1, -1, false); }
        if (!r.WaitExit(30000)) r.Kill();
        var j = r.Out(); var t = Eval(r, j, r.assignedTicks); r.Dispose(); return t;
    }
    static string Sum(string name, List<Trial> ts)
    {
        int n = ts.Count, exp = ts.Count(t => t.exposed), aft = ts.Count(t => t.okAfterAssign), asg = ts.Count(t => t.assignedOk);
        return $"{name}: trials={n} assigned={asg} exposed(childReadOKbeforeAssign)={exp} readOKafterAssign={aft} | assignLatency {H.Pct(ts.Where(t => t.assignLatMs >= 0).Select(t => t.assignLatMs).ToList())} | childFirstAction-after-create {H.Pct(ts.Where(t => t.firstActionMs >= 0).Select(t => t.firstActionMs).ToList())}";
    }

    public static int Run(Dictionary<string, string> o)
    {
        H.Init(o, "poc2"); canary = "CANARY-" + Guid.NewGuid().ToString("N");
        H.Say("P2-env", "INFO", H.OsLine());
        childExe = Path.Combine(H.Work, "pocchild.exe"); File.Copy(H.Self, childExe, true);
        if (!H.SetCanary(canary)) { H.Say("P2-0 clipboard usable", "NOT TESTED", "harness clipboard unusable"); return 0; }
        int n = int.Parse(o.GetValueOrDefault("n", "25"));

        // ---- P2-1 method B: suspended -> assign -> resume
        var tb = new List<Trial>(); for (int i = 0; i < n; i++) tb.Add(Direct(true, -1, 500));
        H.Say("P2-1 method B (CREATE_SUSPENDED, assign, resume): child never reads clipboard", (tb.All(t => t.assignedOk) && tb.All(t => !t.exposed && !t.okAfterAssign && !t.hadOk)) ? "PASS" : "FAIL", Sum("B", tb) + $" childEverReadOK={tb.Count(t => t.hadOk)}");

        // ---- P2-2 method A immediate: normal create, assign right after CreateProcess returns (in the same thread)
        var ta = new List<Trial>(); for (int i = 0; i < n; i++) ta.Add(Direct(false, -1, 500));
        H.Say("P2-2 method A immediate (assign right after CreateProcess returns)", "INFO", Sum("A-immediate", ta) + " | exposed>0 proves a window; exposed=0 only means this launcher won this race for this child image (CLR startup), NOT that no window exists");
        H.Say("P2-2b method A: restriction enforced on the already-running process after assignment", ta.All(t => t.assignedOk) ? (ta.Any(t => t.okAfterAssign) ? "FAIL" : "PASS") : "NOT TESTED", $"readOKafterAssign={ta.Count(t => t.okAfterAssign)} of {ta.Count}; assigned={ta.Count(t => t.assignedOk)}");

        // ---- P2-3 method A with injected assignment delay (models a reactive watcher with latency)
        foreach (var d in new[] { 10, 30, 60, 100, 200 })
        {
            var ts = new List<Trial>(); for (int i = 0; i < 10; i++) ts.Add(Direct(false, d, 600));
            H.Say($"P2-3 method A, assignment delayed {d} ms", "INFO", Sum($"A-delay{d}", ts));
        }
        var sweepProof = false; // set below from a dedicated summary trial
        { var ts = new List<Trial>(); for (int i = 0; i < 10; i++) ts.Add(Direct(false, 300, 800)); sweepProof = ts.Any(t => t.exposed);
          H.Say("P2-3z window demonstrable: child reads canary successfully before a late assignment (300 ms)", sweepProof ? "PASS" : "FAIL", Sum("A-delay300", ts)); }

        // ---- P2-4 reactive watchers (a separate observer detects the new process, then assigns it)
        foreach (var kind in new[] { "poll", "wmi" })
        {
            ManagementEventWatcher? w = null; Det? cur = null; var lk = new object(); string? skip = null;
            void OnPid(int pid)
            {
                Det? d; lock (lk) { d = cur; if (d == null || d.pid != 0) return; d.pid = pid; }
                d.detect = H.Now(); var h = N.OpenProcess(N.PROC_SET_QUOTA | N.PROC_TERMINATE | N.PROC_QUERY_LIMITED, false, pid);
                if (h == IntPtr.Zero) { d.err = System.Runtime.InteropServices.Marshal.GetLastWin32Error(); d.ev.Set(); return; }
                d.assigned = H.Assign(jobFor(d), h, out var e); d.assign = H.Now(); d.err = e; N.CloseHandle(h); d.ev.Set();
            }
            IntPtr jobHandle = IntPtr.Zero; IntPtr jobFor(Det d) => jobHandle;
            if (kind == "wmi")
            {
                try { w = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace WHERE ProcessName='pocchild.exe'")); w.EventArrived += (s, e) => OnPid(Convert.ToInt32(e.NewEvent.Properties["ProcessID"].Value)); w.Start(); Thread.Sleep(2500); }
                catch (Exception ex) { skip = ex.GetType().Name + ": " + ex.Message; }
            }
            if (skip != null) { H.Say("P2-4 reactive watcher (WMI Win32_ProcessStartTrace)", "NOT TESTED", skip); continue; }
            var ts = new List<Trial>(); int noDetect = 0; int trials = Math.Min(n, 20);
            for (int i = 0; i < trials; i++)
            {
                var d = new Det(); var jr = H.MakeJob(RW); jobHandle = jr.h; lock (lk) cur = d;
                var stop = false; Thread? poller = null;
                if (kind == "poll") { poller = new Thread(() => { while (!stop && d.pid == 0) { foreach (var p in Process.GetProcessesByName("pocchild")) { int id = p.Id; p.Dispose(); OnPid(id); } } }) { IsBackground = true }; poller.Start(); }
                var r = H.Start(null, $"race-child --canary {canary} --ms 1500", false, -1, childExe);
                bool got = d.ev.Wait(4000); stop = true; poller?.Join(1000);
                if (!got) noDetect++;
                if (r.hProc != IntPtr.Zero && !r.WaitExit(20000)) r.Kill();
                var j = r.Out(); var t = Eval(r, j, d.assign, d.detect); ts.Add(t);
                lock (lk) cur = null; r.Dispose(); N.CloseHandle(jr.h); jobHandle = IntPtr.Zero;
            }
            w?.Stop(); w?.Dispose();
            int exp = ts.Count(t => t.exposed);
            H.Say($"P2-4 reactive watcher '{kind}': process gets clipboard access before the policy is attached", "INFO", Sum($"reactive-{kind}", ts) + $" | detectLatency {H.Pct(ts.Where(t => t.detectMs >= 0).Select(t => t.detectMs).ToList())} | notDetected={noDetect}");
            H.Say($"P2-4b reactive '{kind}': exposure proven (exposed trials > 0)", exp > 0 ? "PASS" : "INFO", $"exposed={exp}/{ts.Count}; PASS here means 'a window was measured', not that the mechanism works");
        }

        // ---- P2-5 process already in another job
        {
            string Try(JobSpec first, JobSpec second, out bool secondOk, out int secondErr)
            {
                var p = H.Create($"\"{childExe}\" sleep --ms 15000", N.CREATE_SUSPENDED | N.CREATE_NO_WINDOW, out var ce); secondOk = false; secondErr = ce;
                if (p == null) return "create-failed"; var a = H.MakeJob(first); var b = H.MakeJob(second);
                bool ok1 = H.Assign(a.h, p.hProc, out var e1); secondOk = H.Assign(b.h, p.hProc, out secondErr);
                p.Kill(); N.CloseHandle(a.h); N.CloseHandle(b.h); p.Dispose(); return $"first(uiRead={(first.ui & N.UI_READCLIP) != 0}) assigned={ok1}(err={e1}); second(ui=0x{second.ui:X}) assigned={secondOk} err={H.Err(secondErr)}";
            }
            var none = new JobSpec { ui = 0 };
            var d1 = Try(none, RW, out var ok, out _); H.Say("P2-5a process already in job A (no UI limits); assign to job B WITH clipboard limits", !ok ? "PASS" : "FAIL", "documented expectation: second assignment fails. " + d1);
            var d2 = Try(none, none, out ok, out _); H.Say("P2-5b process in job A (no UI limits); assign to job B (no UI limits) = nested job", ok ? "PASS" : "FAIL", "documented expectation: allowed on Windows 8+/Server 2012+. " + d2);
            var d3 = Try(RW, none, out ok, out _); H.Say("P2-5c process in job A WITH clipboard limits; assign to job B without UI limits", "INFO", "documented: nesting only when neither job has UI limits. " + d3 + $" -> assigned={ok}");
            var d4 = Try(RW, RW, out ok, out _); H.Say("P2-5d both jobs with clipboard limits", "INFO", d4 + $" -> assigned={ok}");
        }

        // ---- P2-6 child processes: inheritance, WMI creation, breakaway
        {
            var cases = new (string name, JobSpec js, string flag, bool expectInJob)[]
            {
                ("job without BREAKAWAY_OK, plain child", new JobSpec { ui = N.UI_READCLIP | N.UI_WRITECLIP }, "none", true),
                ("job without BREAKAWAY_OK, child with CREATE_BREAKAWAY_FROM_JOB", new JobSpec { ui = N.UI_READCLIP | N.UI_WRITECLIP }, "flag", false),
                ("job WITH BREAKAWAY_OK, child with CREATE_BREAKAWAY_FROM_JOB", new JobSpec { ui = N.UI_READCLIP | N.UI_WRITECLIP, flags = N.LIM_BREAKAWAY_OK }, "flag", false),
                ("job WITH BREAKAWAY_OK, plain child", new JobSpec { ui = N.UI_READCLIP | N.UI_WRITECLIP, flags = N.LIM_BREAKAWAY_OK }, "none", true),
                ("job WITH SILENT_BREAKAWAY_OK, plain child", new JobSpec { ui = N.UI_READCLIP | N.UI_WRITECLIP, flags = N.LIM_SILENT_BREAKAWAY }, "none", false),
            };
            int k = 0;
            foreach (var c in cases)
            {
                k++; var r = H.Start(c.js, $"breakaway --flag {c.flag} --hold-ms 9000", true);
                bool got = r.WaitOutFile(20000); var j = r.Out(); int cpid = (int)H.Lng(j, "childPid"); bool created = H.Bool(j, "created");
                string detail; string st;
                if (!got) { st = "NOT TESTED"; detail = "no output from job process"; }
                else if (!created) { st = c.flag == "flag" && !c.name.Contains("WITH") ? "PASS" : "INFO"; detail = $"child creation failed err={H.Err((int)H.Lng(j, "err"))} (breakaway refused)"; }
                else { bool inJob = H.InJob(cpid, r.hJob, out var ie); st = (inJob == c.expectInJob) ? "PASS" : "FAIL"; detail = $"childPid={cpid} childInJob={inJob} expectedInJob={c.expectInJob} (openErr={ie})"; var h = N.OpenProcess(N.PROC_TERMINATE, false, cpid); if (h != IntPtr.Zero) { N.TerminateProcess(h, 1); N.CloseHandle(h); } }
                H.Say($"P2-6.{k} {c.name}", st, detail); r.Dispose();
            }
            // WMI
            var rw = H.Start(RW, "wmi-child --hold-ms 15000", true);
            bool gw = rw.WaitOutFile(40000); var jw = rw.Out(); int wp = (int)H.Lng(jw, "wmiPid");
            if (!gw || wp == 0) H.Say("P2-6.6 child created through WMI Win32_Process.Create from inside the job", "NOT TESTED", $"no pid obtained: {jw?.ToJsonString()}");
            else
            {
                bool inJob = H.InJob(wp, rw.hJob, out var ie);
                H.Say("P2-6.6 child created through WMI Win32_Process.Create from inside the job is NOT in the job (escape)", (!inJob && ie == 0) ? "PASS" : (ie != 0 ? "NOT TESTED" : "FAIL"), $"wmiPid={wp} inJob={inJob} openErr={ie} json={jw?.ToJsonString()} (PASS = escape demonstrated)");
                var h = N.OpenProcess(N.PROC_TERMINATE, false, wp); if (h != IntPtr.Zero) { N.TerminateProcess(h, 1); N.CloseHandle(h); }
            }
            rw.Dispose();
            // ActiveProcessLimit=1 (job that forbids any child)
            var (ra, ja) = H.RunWait(new JobSpec { ui = 0, activeLimit = 1 }, "spawn-test");
            H.Say("P2-6.7 ActiveProcessLimit=1 blocks CreateProcess of a child", (ra.assigned && ja != null && !H.Bool(ja, "spawned")) ? "PASS" : "FAIL", $"assigned={ra.assigned} child={ja?.ToJsonString()}"); ra.Dispose();
            var (rb, jb) = H.RunWait(new JobSpec { ui = 0 }, "spawn-test");
            H.Say("P2-6.7b negative control: job without ActiveProcessLimit allows a child", (rb.assigned && H.Bool(jb, "spawned")) ? "PASS" : "FAIL", $"child={jb?.ToJsonString()}"); rb.Dispose();
        }

        // ---- P2-7 assignment failure modes
        {
            var p = H.Create($"\"{childExe}\" sleep --ms 15000", N.CREATE_SUSPENDED | N.CREATE_NO_WINDOW, out _);
            if (p != null)
            {
                var weak = N.OpenProcess(N.PROC_QUERY_LIMITED | N.PROC_TERMINATE, false, p.pid); var jr = H.MakeJob(RW);
                bool ok = weak != IntPtr.Zero && H.Assign(jr.h, weak, out var e);
                int err = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                H.Say("P2-7a assignment with a process handle lacking PROCESS_SET_QUOTA fails and is reported", !ok ? "PASS" : "FAIL", $"assigned={ok} err={H.Err(err)}");
                p.Kill(); p.WaitExit(5000); bool ok2 = H.Assign(jr.h, p.hProc, out var e2);
                H.Say("P2-7b assignment to an already terminated process", "INFO", $"assigned={ok2} err={H.Err(e2)}");
                if (weak != IntPtr.Zero) N.CloseHandle(weak); N.CloseHandle(jr.h); p.Dispose();
            }
            else H.Say("P2-7", "NOT TESTED", "could not create suspended child");
        }
        H.ClipSet(""); H.Say("P2-cleanup", "INFO", "clipboard cleared; all jobs closed (KILL_ON_JOB_CLOSE); watcher stopped");
        return 0;
    }
}

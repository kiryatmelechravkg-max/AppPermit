using System.Text.Json.Nodes;

namespace AppPermit.Poc;

/// PoC-1: Job Object UI restrictions (READCLIPBOARD / WRITECLIPBOARD) measured with real clipboard operations.
static class Poc1
{
    public static int Run(Dictionary<string, string> o)
    {
        H.Init(o, "poc1"); var canary = "CANARY-" + Guid.NewGuid().ToString("N");
        H.Say("P1-env", "INFO", H.OsLine());
        var b = H.SetCanary(canary);
        if (!b) { H.Say("P1-0 clipboard usable by the harness", "NOT TESTED", "harness could not set/get its own clipboard: " + H.ClipGet()); return 0; }
        H.Say("P1-0 clipboard usable by the harness (set+get roundtrip)", "PASS", "canary set and read back");
        var RW = new JobSpec { ui = N.UI_READCLIP | N.UI_WRITECLIP };
        var R = new JobSpec { ui = N.UI_READCLIP }; var W = new JobSpec { ui = N.UI_WRITECLIP }; var NONE = new JobSpec { ui = 0 };

        string Desc(Running r, JsonNode? j) => $"createErr={r.createErr} assigned={r.assigned} assignErr={r.assignErr} jobUiReadback=0x{r.job?.readUi:X} uiSet={r.job?.uiOk} exit={(r.hProc != IntPtr.Zero ? r.ExitCode() : -1)} childJson={(j?.ToJsonString() ?? "null")}";
        bool Gets(JsonNode? j) => H.Bool(j, "ok") && H.Str(j, "text") == canary;
        string Now() { var c = H.ClipGet(); return c.ok ? c.text ?? "" : "<unreadable>"; }

        // T1 control: ordinary process (no job) reads the canary
        { var (r, j) = H.RunWait(null, "clip-get"); H.Say("P1-1 control: ordinary process reads clipboard", Gets(j) ? "PASS" : "FAIL", Desc(r, j)); r.Dispose(); }

        // T2 READCLIPBOARD blocks reads (job assigned before the process runs)
        { H.SetCanary(canary); var (r, j) = H.RunWait(R, "clip-get"); bool blocked = !Gets(j);
          H.Say("P1-2 job READCLIPBOARD: process cannot read clipboard", (r.assigned && blocked && j != null && r.job!.readUi == N.UI_READCLIP) ? "PASS" : "FAIL", Desc(r, j)); r.Dispose(); }

        // T3 WRITECLIPBOARD blocks writes (verified from the harness side, not from the child's return value)
        { H.SetCanary(canary); var (r, j) = H.RunWait(W, "clip-set --text WRITTEN-BY-JOB"); var now = Now();
          H.Say("P1-3 job WRITECLIPBOARD: process cannot change clipboard", (r.assigned && now == canary) ? "PASS" : "FAIL", Desc(r, j) + $" clipboardAfter={now}"); r.Dispose(); }

        // T4 selectivity (negative tests): limits must not affect the other direction or jobs without UI limits
        { H.SetCanary(canary); var (r, j) = H.RunWait(W, "clip-get"); H.Say("P1-4a job WRITE-only: read still works", Gets(j) ? "PASS" : "FAIL", Desc(r, j)); r.Dispose(); }
        { H.SetCanary(canary); var (r, j) = H.RunWait(R, "clip-set --text WRITTEN-BY-JOB"); var now = Now(); H.Say("P1-4b job READ-only: write still works", now == "WRITTEN-BY-JOB" ? "PASS" : "FAIL", Desc(r, j) + $" clipboardAfter={now}"); r.Dispose(); }
        { H.SetCanary(canary); var (r, j) = H.RunWait(NONE, "clip-get"); H.Say("P1-4c job without UI limits: read works", (r.assigned && Gets(j)) ? "PASS" : "FAIL", Desc(r, j)); r.Dispose(); }
        { H.SetCanary(canary); var (r, j) = H.RunWait(NONE, "clip-set --text WRITTEN-BY-JOB"); var now = Now(); H.Say("P1-4d job without UI limits: write works", (r.assigned && now == "WRITTEN-BY-JOB") ? "PASS" : "FAIL", Desc(r, j) + $" clipboardAfter={now}"); r.Dispose(); }

        // T5 children inherit the restriction (CreateProcess from inside the job), incl. real applications
        { H.SetCanary(canary); var (r, j) = H.RunWait(RW, "clip-child --mode get"); var g = j?["grandchild"]; H.Say("P1-5a grandchild (CreateProcess) cannot read", (r.assigned && j != null && !Gets(g)) ? "PASS" : "FAIL", Desc(r, j)); r.Dispose(); }
        { H.SetCanary(canary); var (r, j) = H.RunWait(RW, "clip-child --mode set"); var now = Now(); H.Say("P1-5b grandchild (CreateProcess) cannot write", (r.assigned && j != null && now == canary) ? "PASS" : "FAIL", Desc(r, j) + $" clipboardAfter={now}"); r.Dispose(); }
        foreach (var kind in new[] { "ole-get", "ps-getclip" })
        {
            H.SetCanary(canary);
            var (c, cj) = H.RunWait(null, $"spawn-ps --kind {kind}"); var cso = H.Str(cj, "stdout") ?? ""; bool ctl = cso.Contains(canary);
            H.Say($"P1-5c control (no job): powershell {kind} reads clipboard", cso.Contains("TEXT=") ? (ctl ? "PASS" : "FAIL") : "NOT TESTED", $"stdout={cso.Trim()}"); c.Dispose();
            var (r, j) = H.RunWait(RW, $"spawn-ps --kind {kind}"); var so = H.Str(j, "stdout") ?? "";
            var st = !so.Contains("TEXT=") ? "NOT TESTED" : (!so.Contains(canary) ? "PASS" : "FAIL");
            H.Say($"P1-5d in RW job: powershell {kind} (.NET/OLE clipboard API) cannot read", st, Desc(r, j) + (st == "NOT TESTED" ? " (powershell produced no TEXT= marker inside the job)" : "")); r.Dispose();
        }
        { H.SetCanary(canary); var (c, cj) = H.RunWait(null, "spawn-ps --kind clip-exe"); var now = Now(); H.Say("P1-5e control (no job): clip.exe writes clipboard", now.StartsWith("WRITTEN-BY-CLIPEXE") ? "PASS" : "FAIL", $"clipboardAfter={now}"); c.Dispose(); }
        { H.SetCanary(canary); var (r, j) = H.RunWait(RW, "spawn-ps --kind clip-exe"); var now = Now(); H.Say("P1-5f in RW job: clip.exe (Microsoft binary) cannot write", (r.assigned && now == canary) ? "PASS" : "FAIL", Desc(r, j) + $" clipboardAfter={now}"); r.Dispose(); }

        // T6 failure detection: SetInformationJobObject misuse must be observable
        {
            var job = N.CreateJobObjectW(IntPtr.Zero, null); var u = new JOB_UI { UIRestrictionsClass = N.UI_READCLIP };
            bool badLen = N.SetInformationJobObject(job, 4, ref u, 1); int e1 = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            bool badCls = N.SetInformationJobObject(job, 999, ref u, 4); int e2 = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            H.Say("P1-6 failed limit application is detectable (return value + GetLastError)", (!badLen && !badCls) ? "PASS" : "FAIL", $"wrongLength ok={badLen} err={H.Err(e1)}; wrongClass ok={badCls} err={H.Err(e2)}");
            N.CloseHandle(job);
        }
        // T7 read-back of the applied limit (API state, not behaviour: reported separately from behaviour tests)
        { var jr = H.MakeJob(RW); H.Say("P1-7 QueryInformationJobObject read-back equals requested UI flags", jr.readUi == RW.ui ? "PASS" : "FAIL", $"requested=0x{RW.ui:X} readback=0x{jr.readUi:X} (API-state only; behaviour verified by P1-2..P1-5)"); N.CloseHandle(jr.h); }
        // cleanup: clear clipboard
        H.ClipSet("");
        H.Say("P1-cleanup", "INFO", "clipboard cleared by harness; all job handles closed (KILL_ON_JOB_CLOSE)");
        return 0;
    }
}

// 3.3 - W5 (atomicity / crash cleanup) and W6 (persistent filter survives its creator). Report: artifacts\findings\w330-w5w6.md
// W5a: transaction with 2 block filters is ABORTED -> nothing remains, blocked copy still connects.
// W5b: a holder process installs a dynamic BLOCK filter, the cell is blocked, the holder is KILLED -> filter gone, cell connects, state clean.
// W6 : a process creates a PERSISTENT provider/sublayer/BLOCK filter and EXITS -> filter still there and still blocking; deleted by a different process; state clean.
// NOT tested: reboot, BFE restart (could cut the machine's networking), crash of the process in the middle of a commit.
using System.Diagnostics;
using System.Net;
using System.Security.Principal;
using System.Xml;

static partial class Program
{
    static readonly Guid PProv = Guid.Parse("8ab45476-6864-4b0f-ab8a-6a6e4981a4e0"), PSub = Guid.Parse("f85f17d7-7a5d-4afe-9e03-297ff96e3700"), PFilt = Guid.Parse("b1a3c0de-3300-4330-9a33-0000000330b1");

    static int Stage330()
    {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) { Console.WriteLine("Run from an elevated PowerShell."); return 2; }
        Console.WriteLine("3.3: W5 (abort, crash cleanup) and W6 (persistent filter survives its creator). Block filters scoped to a test EXE copy + loopback + one port.");
        Console.WriteLine(@"EMERGENCY: powershell -File .\tools\wfp-rollback.ps1 -Execute ; dotnet run --project tools\MgWfp -- persist-del");
        var checks = new List<Chk>(); var doc = new List<string>();
        void Add(string n, bool p, string d) { checks.Add(new Chk(n, p, d)); Console.WriteLine($"{(p ? "PASS" : "FAIL")}  {n}: {d}"); }
        Baseline = ChildState(out var bn); Thread.Sleep(5000); var b2 = ChildState(out _);
        if (Baseline == null || b2 == null || Baseline.Provider != "absent" || Baseline.Sublayer != "absent" || Baseline.Ours.Count != 0 || b2.KeyHash != Baseline.KeyHash || b2.Total != Baseline.Total) { Console.WriteLine("Baseline not clean/stable - stopping. " + bn); return 1; }
        doc.Add($"Baseline: {Describe(Baseline)}");
        var root = RepoRoot(); var ws = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "mg-test-wfp-" + Guid.NewGuid().ToString("N")[..8]);
        Child? holder = null; var lo4 = IPAddress.Loopback; bool persistentCreated = false;
        try
        {
            var probeDir = FindBinDir(root, "ProbeApp"); var netDir = FindBinDir(root, "NetServer"); if (probeDir == null || netDir == null) throw new InvalidOperationException("build first");
            Directory.CreateDirectory(ws); CopyDir(probeDir, Path.Combine(ws, "blocked")); var blockedExe = Path.Combine(ws, "blocked", "ProbeApp.exe");
            var a4 = StartServer(Path.Combine(netDir, "NetServer.exe"), ws, "127.0.0.1", "a4");
            var pre = OutByExe(ws, "pre blocked->A", blockedExe, a4, lo4); Add("C0 pre: blocked copy connects", pre.ok, pre.detail); if (!pre.ok) throw new InvalidOperationException("pre-control failed");

            // W5a abort
            using (var e = new Eng(true))
            {
                Check(Fwp.FwpmTransactionBegin0(e.H, 0), "begin"); CreateObjects(e.H);
                var i1 = AddBlockFilterEx(e.H, Guid.Parse("b1a3c0de-3300-4330-9a33-0000000330c1"), LayerConnectV4, "MG 3.3 abort test 1", blockedExe, false, CondRemotePort, (ushort)a4.Port);
                var i2 = AddBlockFilterEx(e.H, Guid.Parse("b1a3c0de-3300-4330-9a33-0000000330c2"), LayerConnectV4, "MG 3.3 abort test 2", blockedExe, false, CondRemotePort, (ushort)a4.Port);
                doc.Add($"W5a: two filters added inside the transaction (ids {i1},{i2}); aborting");
                var rc = Fwp.FwpmTransactionAbort0(e.H); Add("W5a: FwpmTransactionAbort0 returned success", rc == 0, $"0x{rc:X8}");
                var mid = OutByExe(ws, "W5a after abort (engine handle still open)", blockedExe, a4, lo4); Add("W5a: after abort the blocked copy still connects", mid.ok, mid.detail);
                var fl = new List<string>(); bool clean = WaitClean(fl, "W5a independent view after abort", 10, true); Add("W5a: independent view clean (no provider, sublayer, filters; hash = baseline)", clean, fl.FirstOrDefault() ?? "");
            }

            // W5b crash cleanup
            holder = Spawn("hold-block", blockedExe, a4.Port.ToString());
            if (!holder.Ready.Wait(30000)) throw new InvalidOperationException("holder not ready: " + holder.Text);
            var st = ChildState(out var sn); Add("W5b: holder installed exactly 1 filter of ours (independent view)", st != null && st.Ours.Count == 1, st == null ? sn : Describe(st));
            var blk = BlockedAttempt(ws, "W5b blocked while holder alive", blockedExe, a4, lo4); Add("W5b: cell is blocked while the holder lives", blk.blocked, blk.detail);
            holder.P.Kill(true); holder.P.WaitForExit(10000); doc.Add("W5b: holder hard-killed");
            var fl2 = new List<string>(); bool clean2 = WaitClean(fl2, "W5b independent view after the holder was killed", 15, true); Add("W5b: all dynamic objects vanished with the holder (strict clean)", clean2, fl2.FirstOrDefault() ?? "");
            var after = OutByExe(ws, "W5b blocked copy after the kill", blockedExe, a4, lo4); Add("W5b: blocked copy connects again after the kill", after.ok, after.detail);

            // W6 persistent
            var pa = RunExe(Environment.ProcessPath!.EndsWith("dotnet.exe", StringComparison.OrdinalIgnoreCase) ? Environment.ProcessPath! : Environment.ProcessPath!, Environment.ProcessPath!.EndsWith("dotnet.exe", StringComparison.OrdinalIgnoreCase) ? new[] { typeof(Program).Assembly.Location, "persist-add", blockedExe, a4.Port.ToString() } : new[] { "persist-add", blockedExe, a4.Port.ToString() }, 60000);
            persistentCreated = true; doc.Add("W6 persist-add: " + pa.text.Trim().Replace("\r", "").Replace("\n", " | ")); Add("W6: creator process added persistent provider+sublayer+filter and exited", pa.exit == 0 && pa.text.Contains("DONE"), $"exit={pa.exit}");
            var df = Path.Combine(ws, "dump-p.xml"); DumpTo(df); var dd = new XmlDocument(); dd.Load(df);
            var node = dd.SelectSingleNode($"//*[local-name()='filterKey' and contains(translate(text(),'ABCDEF','abcdef'),'{PFilt}')]/parent::*");
            var flags = node?.SelectSingleNode("*[local-name()='flags']")?.InnerText ?? "?"; var act = node?.SelectSingleNode("*[local-name()='action']/*[local-name()='type']")?.InnerText;
            Add("W6: after the creator exited, the filter is present in the engine as a PERSISTENT BLOCK", node != null && act == "FWP_ACTION_BLOCK" && flags.Contains("PERSISTENT"), node == null ? "not found" : $"action={act} flags={flags.Trim()}");
            var pb = BlockedAttempt(ws, "W6 blocked by the persistent filter (creator gone)", blockedExe, a4, lo4); Add("W6: cell is blocked although the creator process is gone", pb.blocked, pb.detail);
            var pd = RunExe(Environment.ProcessPath!, Environment.ProcessPath!.EndsWith("dotnet.exe", StringComparison.OrdinalIgnoreCase) ? new[] { typeof(Program).Assembly.Location, "persist-del" } : new[] { "persist-del" }, 60000);
            doc.Add("W6 persist-del (different process): " + pd.text.Trim().Replace("\r", "").Replace("\n", " | ")); persistentCreated = false;
            var fl3 = new List<string>(); bool clean3 = WaitClean(fl3, "W6 independent view after deleting the persistent objects", 10, true); Add("W6: after deletion by another process the state equals the baseline", clean3, fl3.FirstOrDefault() ?? "");
            var p5 = OutByExe(ws, "W6 after delete", blockedExe, a4, lo4); Add("W6: blocked copy connects again after the persistent filter was deleted", p5.ok, p5.detail);
        }
        catch (Exception ex) { Add("EXCEPTION", false, ex.Message); }
        finally
        {
            try { if (holder != null && !holder.P.HasExited) holder.P.Kill(true); } catch { }
            if (persistentCreated) { var d = RunExe(Environment.ProcessPath!, Environment.ProcessPath!.EndsWith("dotnet.exe", StringComparison.OrdinalIgnoreCase) ? new[] { typeof(Program).Assembly.Location, "persist-del" } : new[] { "persist-del" }, 60000); doc.Add("cleanup persist-del: " + d.text.Trim().Replace("\r", "").Replace("\n", " | ")); }
            lock (TrackedProcs) foreach (var p in TrackedProcs) { try { if (!p.HasExited) p.Kill(true); } catch { } }
            foreach (var p in TrackedProcs) { try { p.WaitForExit(5000); } catch { } }
            for (int i = 0; i < 10 && Directory.Exists(ws); i++) { try { Directory.Delete(ws, true); } catch { Thread.Sleep(500); } }
        }
        var fin = new List<string>(); bool fclean = WaitClean(fin, "FINAL independent WFP view", 10, true); Add("WFP final state clean", fclean, fin.FirstOrDefault() ?? "");
        bool all = checks.All(c => c.Pass);
        var md = new List<string> { "# 3.3 - W5 abort / crash cleanup, W6 persistent filter", "", $"Verdict: **{(all ? "PASS" : "FAIL")}**", "" }; md.AddRange(doc.Select(l => "- " + l));
        md.Add(""); md.Add("| check | result | detail |"); md.Add("|---|---|---|"); foreach (var c in checks) md.Add($"| {c.Name} | {(c.Pass ? "PASS" : "FAIL")} | {c.Detail.Replace("|", "/")} |");
        md.Add(""); md.Add("NOT tested: reboot, BFE restart, crash in the middle of a commit."); 
        var dir = Path.Combine(root, "artifacts", "findings"); Directory.CreateDirectory(dir); File.WriteAllLines(Path.Combine(dir, "w330-w5w6.md"), md);
        Console.WriteLine($"\nVerdict: {(all ? "PASS" : "FAIL")}   Report: {Path.Combine(dir, "w330-w5w6.md")}");
        return all ? 0 : 1;
    }
}

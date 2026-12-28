// Phase 4 - AppContainer + WFP combined. A ProbeApp copy runs INSIDE an AppContainer that holds the internetClient capability (network allowed by the container),
// then ONE WFP Block filter (app id = that exe copy, remote = one external IPv4, port 443) is added. Proves the two layers compose:
// the container alone allows the connection, the WFP filter on top blocks exactly that app/destination, others are unaffected, removal restores it.
// Also records (does not require) what the container does WITHOUT the capability. Report: artifacts\findings\w400-combo.md
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Xml;
using System.Xml.Linq;
using MagenGuard.Enforcement;

static partial class Program
{
    static int Stage400()
    {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) { Console.WriteLine("Run from an elevated PowerShell."); return 2; }
        Console.WriteLine("Phase 4: AppContainer (+internetClient) with ONE WFP Block filter on the same exe, remote = one external IPv4:443.");
        Console.WriteLine(@"EMERGENCY: powershell -File .\tools\wfp-rollback.ps1 -Execute -StopCapture ; powershell -File .\tools\cleanup-poc.ps1");
        var checks = new List<Chk>(); var doc = new List<string>(); var capDoc = new List<string>();
        void Add(string n, bool p, string d) { checks.Add(new Chk(n, p, d)); Console.WriteLine($"{(p ? "PASS" : "FAIL")}  {n}: {d}"); }
        Baseline = ChildState(out var bn); Thread.Sleep(5000); var b2 = ChildState(out _);
        if (Baseline == null || b2 == null || Baseline.Provider != "absent" || Baseline.Sublayer != "absent" || Baseline.Ours.Count != 0 || b2.KeyHash != Baseline.KeyHash || b2.Total != Baseline.Total) { Console.WriteLine("Baseline not clean/stable - stopping. " + bn); return 1; }
        doc.Add($"Baseline: {Describe(Baseline)}");
        var root = RepoRoot(); var ws = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "mg-test-wfp-" + Guid.NewGuid().ToString("N")[..8]);
        Eng? eng = null; Child? wd = null; AppContainerProfile? prof = null; AclGrant? grant = null; bool capAttempted = false, capStopped = false; ulong fid = 0;
        try
        {
            var st0 = RunExe("netsh.exe", new[] { "wfp", "capture", "status" }, 30000); var n0 = string.Join(" ", st0.text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            if (!(st0.exit == 0 && !st0.timedOut && n0.Equals("No capture is in progress.", StringComparison.OrdinalIgnoreCase))) throw new InvalidOperationException("capture state not clear: " + n0);
            var probeDir = FindBinDir(root, "ProbeApp"); if (probeDir == null) throw new InvalidOperationException("build first");
            Directory.CreateDirectory(ws); CopyDir(probeDir, Path.Combine(ws, "app")); CopyDir(probeDir, Path.Combine(ws, "control"));
            var appExe = Path.Combine(ws, "app", "ProbeApp.exe"); var controlExe = Path.Combine(ws, "control", "ProbeApp.exe");
            IPAddress? ext = null; try { ext = Dns.GetHostAddresses("github.com").FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork); } catch { }
            if (ext == null) throw new InvalidOperationException("NOT-MEASURED: no external IPv4 could be resolved");
            prof = AppContainerProfile.Create("mg.test.wfp400" + Guid.NewGuid().ToString("N")[..6]);
            grant = AclGrant.Apply(Path.Combine(ws, "app"), prof.Sid, Rights.Read);
            doc.Add($"Workspace {ws}; container {prof.Name} sid {prof.Sid}; external target {ext}:443");
            var internetClient = new SecurityIdentifier("S-1-15-3-1");
            var env = new Dictionary<string, string> { ["MG_TEST_ROOTS"] = ws };

            (bool ok, string d) InContainer(string label, bool cap, int port)
            {
                var r = prof!.Run(appExe, new[] { "net", "connect", "--host", ext!.ToString(), "--port", port.ToString(), "--timeout-ms", "6000" }, env, 25000, Path.Combine(ws, "app"), cap ? new[] { internetClient } : null);
                var j = LastJson(r.Output); bool ok = !r.TimedOut && J(j, "success") == "True";
                return (ok, $"{label}: container{(cap ? "+internetClient" : " (no capability)")} -> {ext}:{port}: success={J(j, "success")} errorName={J(j, "errorName")} exit={r.ExitCode} timedOut={r.TimedOut} raw={(r.Output.Trim().Length > 260 ? r.Output.Trim()[..260] : r.Output.Trim()).Replace("\r", "").Replace("\n", " ")}");
            }
            (bool ok, string d) Normal(string label, string exe, int port)
            { var (x, t, to) = RunExe(exe, new[] { "net", "connect", "--host", ext!.ToString(), "--port", port.ToString(), "--timeout-ms", "6000" }, 25000, Path.GetDirectoryName(exe), env); var j = LastJson(t); return (!to && J(j, "success") == "True", $"{label}: normal process {Path.GetFileName(Path.GetDirectoryName(exe))}\\ProbeApp -> {ext}:{port}: success={J(j, "success")} errorName={J(j, "errorName")}"); }

            var noCap = InContainer("C0 info", false, 443); doc.Add("INFO (not a criterion): " + noCap.d); Console.WriteLine(doc[^1]);
            var pre = InContainer("C0 pre", true, 443); Add("C0 pre: the container WITH internetClient reaches the external address", pre.ok, pre.d);
            if (!pre.ok) throw new InvalidOperationException("NOT-MEASURED: the container with internetClient cannot connect before any filter; the combination cannot be judged (see detail)");
            var pre80 = InContainer("C0 pre other port", true, 80); doc.Add("INFO: " + pre80.d);
            var preCtl = Normal("C0 pre control", controlExe, 443); Add("C0 pre: control copy (normal process) reaches it", preCtl.ok, preCtl.d);

            wd = Spawn("watchdog", Environment.ProcessId.ToString(), "150"); Thread.Sleep(500);
            eng = new Eng(true); Check(Fwp.FwpmTransactionBegin0(eng.H, 0), "begin"); CreateObjects(eng.H);
            fid = AddBlockFilterEx(eng.H, Guid.Parse("b1a3c0de-3400-4340-9a34-0000000340a1"), LayerConnectV4, "MG POC phase 4 BLOCK (container exe -> one external IP:443)", appExe, false, CondRemotePort, 443, 0, null, null, ext);
            Check(Fwp.FwpmTransactionCommit0(eng.H), "commit"); doc.Add($"Block filter id {fid}");
            var stIn = ChildState(out var sn); Add("independent view: exactly 1 filter of ours", stIn != null && stIn.Ours.Count == 1, stIn == null ? sn : Describe(stIn));

            var cab = Path.Combine(ws, "s400.cab"); capAttempted = true; var cs = RunExe("netsh.exe", new[] { "wfp", "capture", "start", "file=" + cab }, 60000, ws); Add("capture started", cs.exit == 0 && !cs.timedOut, $"exit={cs.exit}");
            var w1 = InContainer("W1", true, 443); Add("W1: the container (with its allowed network) is now blocked by the WFP filter", !w1.ok, w1.d);
            var c1 = Normal("C1", controlExe, 443); Add("C1: control copy (other path) still connects", c1.ok, c1.d);
            var c2 = InProcExt(ext, 443); Add("C2: other process still connects", c2.ok, c2.d);
            var c3 = InContainer("C3", true, 80); Add("C3: same container, other port (80) is not blocked", c3.ok || !pre80.ok, c3.d + (pre80.ok ? "" : " (port 80 was not reachable before either: NOT-MEASURED)"));
            var w2 = InContainer("W2 new process", true, 443); Add("W2: a new container process is blocked again", !w2.ok, w2.d);
            Thread.Sleep(1000); var stop = RunExe("netsh.exe", new[] { "wfp", "capture", "stop" }, 240000, ws); capStopped = stop.exit == 0 && !stop.timedOut; Add("capture stopped", capStopped, $"exit={stop.exit}");
            if (File.Exists(cab))
            {
                var ex = Path.Combine(ws, "cap"); Directory.CreateDirectory(ex); RunExe("tar.exe", new[] { "-xf", cab, "-C", ex }, 120000);
                var keep = Path.Combine(root, "artifacts", "wfp"); Directory.CreateDirectory(keep); File.Copy(cab, Path.Combine(keep, "s400-capture.cab"), true);
                var xml = Directory.GetFiles(ex, "*.xml", SearchOption.AllDirectories).FirstOrDefault(); int drops = 0, mine = 0, pkg = 0; var samples = new List<string>();
                if (xml != null)
                {
                    using var xr = XmlReader.Create(xml, new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore }); xr.MoveToContent();
                    while (!xr.EOF)
                    {
                        if (xr.NodeType == XmlNodeType.Element && xr.LocalName.Equals("netEvent", StringComparison.OrdinalIgnoreCase))
                        {
                            var el = (XElement)XNode.ReadFrom(xr); if (!el.ToString().Contains("CLASSIFY_DROP", StringComparison.OrdinalIgnoreCase)) continue; drops++;
                            bool m = el.Descendants().Any(d => d.Name.LocalName.Equals("filterId", StringComparison.OrdinalIgnoreCase) && d.Value.Trim() == fid.ToString());
                            if (m) { mine++; if (el.Descendants().Any(d => d.Name.LocalName.Equals("packageSid", StringComparison.OrdinalIgnoreCase) && d.Value.Contains(prof.Sid.Value, StringComparison.OrdinalIgnoreCase))) pkg++; if (samples.Count < 2) samples.Add(string.Join(" ", el.Descendants().Where(d => !d.HasElements).Select(d => d.Name.LocalName + "=" + d.Value.Trim()).Take(60))); }
                        }
                        else xr.Read();
                    }
                }
                capDoc.Add($"CLASSIFY_DROP events: {drops}; carrying our filter id {fid}: {mine}; of those with the container's package SID: {pkg}"); capDoc.AddRange(samples.Select(s => "sample: " + s));
                Add("drop attribution: >= 1 CLASSIFY_DROP carries our filter id", mine >= 1, $"drops={drops} ours={mine} withPackageSid={pkg}");
            }
            else Add("capture file exists", false, "missing");

            Fwp.FwpmFilterDeleteById0(eng.H, fid); bool clean = RollbackExecute(eng.H); eng.Dispose(); eng = null;
            var fl = new List<string>(); bool strict = WaitClean(fl, "independent view after removal", 10, true); Add("removal: clean (independent view)", strict && clean, fl.FirstOrDefault() ?? "");
            var c5 = InContainer("C5 after removal", true, 443); Add("C5: the container connects again after the filter was removed", c5.ok, c5.d);
            var etsAfter = EtwSessions(); Add("no WFP capture ETW session left", !etsAfter.Any(n => n.Contains("wfp", StringComparison.OrdinalIgnoreCase)), "checked");
        }
        catch (Exception ex) { Add("EXCEPTION", false, ex.Message); }
        finally
        {
            try { if (eng != null) { RollbackExecute(eng.H); eng.Dispose(); } } catch { }
            if (capAttempted && !capStopped) RunExe("netsh.exe", new[] { "wfp", "capture", "stop" }, 240000, ws);
            try { if (wd != null && !wd.P.HasExited) wd.P.Kill(true); } catch { }
            lock (TrackedProcs) foreach (var p in TrackedProcs) { try { if (!p.HasExited) p.Kill(true); } catch { } }
            try { grant?.Dispose(); } catch { } try { prof?.Dispose(); } catch { }
            foreach (var name in new[] { "ProbeApp" }) foreach (var p in Process.GetProcessesByName(name)) { try { p.Kill(true); } catch { } }
            for (int i = 0; i < 10 && Directory.Exists(ws); i++) { try { Directory.Delete(ws, true); } catch { Thread.Sleep(500); } }
        }
        var fin = new List<string>(); bool fclean = WaitClean(fin, "FINAL independent WFP view", 10, true); Add("WFP final state clean", fclean, fin.FirstOrDefault() ?? "");
        bool all = checks.All(c => c.Pass);
        var md = new List<string> { "# Phase 4 - AppContainer + WFP combined", "", $"Verdict: **{(all ? "PASS" : "FAIL")}**", "" }; md.AddRange(doc.Select(l => "- " + l));
        md.Add(""); md.Add("| check | result | detail |"); md.Add("|---|---|---|"); foreach (var c in checks) md.Add($"| {c.Name} | {(c.Pass ? "PASS" : "FAIL")} | {c.Detail.Replace("|", "/")} |");
        md.Add(""); md.Add("## Capture"); md.AddRange(capDoc.Select(l => "- " + l));
        var dir = Path.Combine(root, "artifacts", "findings"); Directory.CreateDirectory(dir); File.WriteAllLines(Path.Combine(dir, "w400-combo.md"), md);
        Console.WriteLine($"\nVerdict: {(all ? "PASS" : "FAIL")}   Report: {Path.Combine(dir, "w400-combo.md")}");
        return all ? 0 : 1;
    }

    static (bool ok, string d) InProcExt(IPAddress ip, int port)
    { try { using var c = new TcpClient(); using var cts = new CancellationTokenSource(6000); c.ConnectAsync(ip, port, cts.Token).AsTask().GetAwaiter().GetResult(); return (true, $"in-process client -> {ip}:{port}: connected"); } catch (Exception e) { return (false, $"in-process client -> {ip}:{port}: {e.GetType().Name} {e.Message}"); } }
}

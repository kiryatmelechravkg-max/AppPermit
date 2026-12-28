// 3.2.1 - ONE Block filter: ALE_AUTH_CONNECT_V4, app id = the test EXE copy, remote 127.0.0.1, remote port = server A's port.
// Dynamic session, our provider and sublayer, non-persistent. Proves (or fails to prove) W1 (blocked), W2 (still blocked after restart),
// W4 (clean removal) for this one filter, with controls and drop attribution from `netsh wfp capture`.
// Writes artifacts\findings\w321-block.md.   Run elevated through tools\wfp-321.ps1.
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Xml;
using System.Xml.Linq;

static partial class Program
{
    const uint ActionBlock = 0x1001; // FWP_ACTION_BLOCK. Used ONLY by AddBlockFilter, which refuses anything that is not scoped to a test EXE + loopback + one port.
    static readonly Guid Block321Key = Guid.Parse("b1a3c0de-3210-4321-9a21-0000000321a1");

    static ulong AddBlockFilter(IntPtr h, string blockedExeDos, ushort port)
    {
        if (!blockedExeDos.Contains("mg-test-wfp-", StringComparison.OrdinalIgnoreCase) || !blockedExeDos.EndsWith("ProbeApp.exe", StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("refusing: block filter must target a ProbeApp copy under mg-test-wfp-*");
        if (port == 0) throw new InvalidOperationException("refusing: port must be a concrete server port");
        var frees = new List<IntPtr>();
        try
        {
            var nt = NtPathOf(blockedExeDos); var bytes = Encoding.Unicode.GetBytes(nt + "\0");
            var data = Marshal.AllocHGlobal(bytes.Length); frees.Add(data); Marshal.Copy(bytes, 0, data, bytes.Length);
            var blobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<ByteBlob0>()); frees.Add(blobPtr);
            Marshal.StructureToPtr(new ByteBlob0 { size = (uint)bytes.Length, data = data }, blobPtr, false);
            int csz = Marshal.SizeOf<FilterCondition0>(); var conds = Marshal.AllocHGlobal(csz * 3); frees.Add(conds);
            Marshal.StructureToPtr(new FilterCondition0 { fieldKey = CondAppId, matchType = 0, conditionValue = new FwpValue0 { type = 12, value = (ulong)(long)blobPtr } }, conds, false);
            Marshal.StructureToPtr(new FilterCondition0 { fieldKey = CondRemoteAddr, matchType = 0, conditionValue = new FwpValue0 { type = 3, value = 0x7F000001 } }, conds + csz, false);
            Marshal.StructureToPtr(new FilterCondition0 { fieldKey = CondRemotePort, matchType = 0, conditionValue = new FwpValue0 { type = 2, value = port } }, conds + 2 * csz, false);
            var pk = Marshal.AllocHGlobal(16); frees.Add(pk); Marshal.Copy(ProviderKey.ToByteArray(), 0, pk, 16);
            var nm = Marshal.StringToHGlobalUni("MagenGuard POC 3.2.1 BLOCK (test EXE only, loopback, one port)"); frees.Add(nm);
            var f = new Filter0
            {
                filterKey = Block321Key, displayData = new DisplayData0 { name = nm }, flags = 0, providerKey = pk,
                layerKey = LayerConnectV4, subLayerKey = SublayerKey, weight = new FwpValue0 { type = 0 },
                numFilterConditions = 3, filterCondition = conds, action = new Action0 { type = ActionBlock }
            };
            Check(Fwp.FwpmFilterAdd0(h, ref f, IntPtr.Zero, out var id), "FwpmFilterAdd0(block)");
            return id;
        }
        finally { foreach (var p in frees) Marshal.FreeHGlobal(p); }
    }

    static string ReadBackBlock(IntPtr h, ulong id, string expectedNt, ushort port, out bool ok)
    {
        ok = false; uint rc = Fwp.FwpmFilterGetById0(h, id, out var p);
        if (rc != 0) return $"id={id} GetById failed 0x{rc:X8}";
        try
        {
            var f = Marshal.PtrToStructure<Filter0>(p); var parts = new List<string>(); bool all = true;
            void C(bool c, string l) { all &= c; parts.Add($"{l}={(c ? "ok" : "BAD")}"); }
            C(f.action.type == ActionBlock, $"action=0x{f.action.type:X}(block)"); C(f.layerKey == LayerConnectV4, "layer=CONNECT_V4"); C(f.subLayerKey == SublayerKey, "our sublayer");
            C(f.providerKey != IntPtr.Zero && Marshal.PtrToStructure<Guid>(f.providerKey) == ProviderKey, "our provider"); C((f.flags & 1) == 0, "non-persistent"); C(f.numFilterConditions == 3, "3 conditions");
            if (f.numFilterConditions == 3)
            {
                int csz = Marshal.SizeOf<FilterCondition0>(); var d = new Dictionary<Guid, FilterCondition0>();
                for (int i = 0; i < 3; i++) { var c = Marshal.PtrToStructure<FilterCondition0>(f.filterCondition + i * csz); d[c.fieldKey] = c; }
                C(d.TryGetValue(CondRemoteAddr, out var a) && a.conditionValue.type == 3 && (uint)a.conditionValue.value == 0x7F000001, "remote=127.0.0.1");
                C(d.TryGetValue(CondRemotePort, out var po) && po.conditionValue.type == 2 && (ushort)po.conditionValue.value == port, $"port={port}");
                string appStr = "?"; bool appOk = false;
                if (d.TryGetValue(CondAppId, out var ap) && ap.conditionValue.type == 12) { var b = Marshal.PtrToStructure<ByteBlob0>((IntPtr)(long)ap.conditionValue.value); appStr = (Marshal.PtrToStringUni(b.data) ?? "?").TrimEnd('\0'); appOk = appStr == expectedNt; }
                C(appOk, "appid=blocked copy"); parts.Add($"appid='{appStr}'");
            }
            ok = all; return $"id={id} " + string.Join(" ", parts);
        }
        finally { Fwp.FwpmFreeMemory0(ref p); }
    }

    // A connect attempt that is EXPECTED to fail. Returns the raw facts; pass = did not connect AND the server saw nothing.
    static (bool blocked, string detail) BlockedAttempt(string ws, string label, string exe, Srv s, IPAddress ip)
    {
        int before = Accepts(s).Count;
        var sw = Stopwatch.StartNew();
        var (exit, text, to) = RunExe(exe, new[] { "net", "connect", "--host", ip.ToString(), "--port", s.Port.ToString(), "--timeout-ms", "5000" }, 20000, Path.GetDirectoryName(exe), new() { ["MG_TEST_ROOTS"] = ws });
        sw.Stop(); Thread.Sleep(500);
        var j = LastJson(text); int delta = Accepts(s).Count - before;
        string? ok = J(j, "success"), err = J(j, "errorName"), code = J(j, "errorCode") ?? J(j, "extra", "errorCode"), msg = J(j, "error") ?? J(j, "message");
        bool blocked = !to && ok != "True" && delta == 0 && j != null;
        return (blocked, $"{label}: success={ok} errorName={err} errorCode={code} msg={msg} after {sw.ElapsedMilliseconds} ms; server accepts +{delta}; raw={(text.Trim().Length > 300 ? text.Trim()[..300] : text.Trim()).Replace("\r", "").Replace("\n", " ")} -> {(blocked ? "BLOCKED (as expected)" : "NOT BLOCKED / not measurable")}");
    }

    static int Stage321()
    {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) { Console.WriteLine("Run from an elevated PowerShell."); return 2; }
        Console.WriteLine("3.2.1: ONE Block filter (CONNECT_V4, test EXE copy, 127.0.0.1, one server port). Dynamic session; watchdog 90 s.");
        Console.WriteLine(@"EMERGENCY: powershell -File .\tools\wfp-rollback.ps1 -Execute -StopCapture ; then powershell -File .\tools\cleanup-poc.ps1");
        var checks = new List<Chk>(); var doc = new List<string>(); var capDoc = new List<string>(); var ctlDoc = new List<string>();
        void Add(string n, bool p, string d) { checks.Add(new Chk(n, p, d)); Console.WriteLine($"{(p ? "PASS" : "FAIL")}  {n}: {d}"); }
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; Cancelled = true; Console.WriteLine("Ctrl+C: stopping at the next step, cleanup will run"); };

        Baseline = ChildState(out var bn); Thread.Sleep(5000); var b2 = ChildState(out _);
        if (Baseline == null || b2 == null || Baseline.Provider != "absent" || Baseline.Sublayer != "absent" || Baseline.Ours.Count != 0 || b2.KeyHash != Baseline.KeyHash || b2.Total != Baseline.Total)
        { Console.WriteLine("Baseline not clean/stable - stopping, nothing created. " + bn); return 1; }
        doc.Add($"Baseline (stable over 5 s): {Describe(Baseline)}"); Console.WriteLine(doc[^1]);

        var root = RepoRoot(); var drive = Path.GetPathRoot(Environment.SystemDirectory)!;
        var ws = Path.Combine(drive, "mg-test-wfp-" + Guid.NewGuid().ToString("N")[..8]);
        Eng? eng = null; Child? wd = null; ulong fid = 0; bool captureAttempted = false, captureStopped = false, removed = false;
        var lo4 = IPAddress.Loopback; var lo6 = IPAddress.IPv6Loopback;
        try
        {
            var st0 = RunExe("netsh.exe", new[] { "wfp", "capture", "status" }, 30000);
            var n0 = string.Join(" ", st0.text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            if (!(st0.exit == 0 && !st0.timedOut && n0.Equals("No capture is in progress.", StringComparison.OrdinalIgnoreCase))) throw new InvalidOperationException("capture state not clearly 'no capture': " + n0);
            var etsBefore = EtwSessions(); var optBefore = ReadEngineOptions();
            var probeDir = FindBinDir(root, "ProbeApp"); var netDir = FindBinDir(root, "NetServer");
            if (probeDir == null || netDir == null) throw new InvalidOperationException("build ProbeApp and NetServer first");
            Directory.CreateDirectory(ws); CopyDir(probeDir, Path.Combine(ws, "blocked")); CopyDir(probeDir, Path.Combine(ws, "control"));
            var blockedExe = Path.Combine(ws, "blocked", "ProbeApp.exe"); var controlExe = Path.Combine(ws, "control", "ProbeApp.exe"); var serverExe = Path.Combine(netDir, "NetServer.exe");
            var a4 = StartServer(serverExe, ws, "127.0.0.1", "a4"); var b4 = StartServer(serverExe, ws, "127.0.0.1", "b4"); var a6 = StartServer(serverExe, ws, "::1", "a6");
            doc.Add($"Workspace {ws}; server A (v4) port {a4.Port}; server B (v4) port {b4.Port}; server A6 (v6) port {a6.Port}");
            Console.WriteLine(doc[^1]);

            // Pre-filter controls: everything must connect
            foreach (var (name, r) in new[] {
                ("C0 pre: blocked copy -> A", OutByExe(ws, "pre blocked->A", blockedExe, a4, lo4)), ("C0 pre: control copy -> A", OutByExe(ws, "pre control->A", controlExe, a4, lo4)),
                ("C0 pre: other process -> A", OutInProc("pre other->A", a4, lo4)), ("C0 pre: blocked copy -> B", OutByExe(ws, "pre blocked->B", blockedExe, b4, lo4)),
                ("C0 pre: blocked copy -> A6 (IPv6)", OutByExe(ws, "pre blocked->A6", blockedExe, a6, lo6)) })
            { ctlDoc.Add(r.detail); Add(name, r.ok, r.detail); }
            if (!checks.All(c => c.Pass)) throw new InvalidOperationException("a pre-filter control failed: something already blocks the flow or the setup is wrong - no filter was created");

            // Watchdog first, then the filter
            wd = Spawn("watchdog", Environment.ProcessId.ToString(), "90");
            Thread.Sleep(500); if (Cancelled) throw new Exception("cancelled before creating the filter");
            eng = new Eng(true);
            Check(Fwp.FwpmTransactionBegin0(eng.H, 0), "transaction begin");
            CreateObjects(eng.H); fid = AddBlockFilter(eng.H, blockedExe, (ushort)a4.Port);
            Check(Fwp.FwpmTransactionCommit0(eng.H), "transaction commit");
            Console.WriteLine($"Block filter installed: id={fid} (lifetime target <= 30 s)");
            var rb = ReadBackBlock(eng.H, fid, NtPathOf(blockedExe), (ushort)a4.Port, out var rbOk); doc.Add("Read back from the engine: " + rb);
            Add("filter read back from the engine is exactly what was meant", rbOk, rb);
            var stIn = ChildState(out var sn); doc.Add("Independent view with the filter: " + (stIn == null ? "n/a " + sn : Describe(stIn)));
            string dumpId = "-";
            {
                try
                {
                    var df = Path.Combine(ws, "dump-with-filter.xml"); DumpTo(df); var dd = new XmlDocument(); dd.Load(df);
                    var item = dd.SelectSingleNode($"//*[local-name()='filterKey' and contains(translate(text(),'ABCDEF','abcdef'),'{Block321Key}')]/parent::*");
                    dumpId = item?.SelectSingleNode("*[local-name()='filterId']")?.InnerText.Trim() ?? "not-found";
                    doc.Add($"Independent `netsh wfp show filters` dump: item with our filter key has filterId={dumpId}, provider={item?.SelectSingleNode("*[local-name()='providerKey']")?.InnerText}, action={item?.SelectSingleNode("*[local-name()='action']/*[local-name()='type']")?.InnerText}; engine-side id from FwpmFilterAdd0 = {fid}");
                }
                catch (Exception e) { doc.Add("DIAG failed: " + e.Message); }
            }
            Add("independent process sees exactly 1 filter of ours, and its filterId equals the id returned by FwpmFilterAdd0", stIn != null && stIn.Ours.Count == 1 && dumpId == fid.ToString(), stIn == null ? "not measurable" : $"ours count={stIn.Ours.Count} dump filterId={dumpId} engine id={fid} total={stIn.Total} (baseline {Baseline.Total}; the global count can drift by itself, so only 'ours' is a criterion)");

            // capture window around the attempts
            var cab = Path.Combine(ws, "s321.cab"); captureAttempted = true; Console.WriteLine("starting netsh wfp capture (max 60 s)...");
            var cs = RunExe("netsh.exe", new[] { "wfp", "capture", "start", "file=" + cab }, 60000, ws); capDoc.Add($"capture start: exit={cs.exit} timedOut={cs.timedOut}");
            Add("capture started", cs.exit == 0 && !cs.timedOut, $"exit={cs.exit}");

            var w1 = BlockedAttempt(ws, "W1 blocked copy -> A (filtered cell)", blockedExe, a4, lo4); ctlDoc.Add(w1.detail); Add("W1: blocked copy cannot connect to A (program error AND server saw nothing)", w1.blocked, w1.detail);
            foreach (var (name, r) in new[] {
                ("C1 control copy (same bytes, other path) -> A", OutByExe(ws, "ctl control->A", controlExe, a4, lo4)), ("C2 other process -> A", OutInProc("ctl other->A", a4, lo4)),
                ("C3 blocked copy -> B (other port)", OutByExe(ws, "ctl blocked->B", blockedExe, b4, lo4)), ("C4 blocked copy over IPv6 -> A6 (v4-only filter)", OutByExe(ws, "ctl blocked->A6", blockedExe, a6, lo6)) })
            { ctlDoc.Add(r.detail); Add(name, r.ok, r.detail); }
            var w2 = BlockedAttempt(ws, "W2 blocked copy, new process -> A", blockedExe, a4, lo4); ctlDoc.Add(w2.detail); Add("W2: a new process of the blocked copy is blocked again", w2.blocked, w2.detail);
            Thread.Sleep(1000);
            var stop = RunExe("netsh.exe", new[] { "wfp", "capture", "stop" }, 240000, ws); captureStopped = stop.exit == 0 && !stop.timedOut; Add("capture stopped", captureStopped, $"exit={stop.exit}");

            // Drop attribution
            var cabOk = File.Exists(cab) && new FileInfo(cab).Length > 0; Add("capture file exists", cabOk, cabOk ? $"{new FileInfo(cab).Length} bytes" : "missing");
            if (cabOk)
            {
                var ex = Path.Combine(ws, "cap"); Directory.CreateDirectory(ex); var tr = RunExe("tar.exe", new[] { "-xf", cab, "-C", ex }, 120000);
                var keep = Path.Combine(root, "artifacts", "wfp"); Directory.CreateDirectory(keep); File.Copy(cab, Path.Combine(keep, "s321-capture.cab"), true);
                var xml = Directory.GetFiles(ex, "*.xml", SearchOption.AllDirectories).FirstOrDefault();
                if (xml == null) Add("drop attribution", false, "NOT-MEASURED: no xml in the capture");
                else
                {
                    int events = 0, drops = 0, mine = 0; var types = new Dictionary<string, int>(); var samples = new List<string>();
                    using var xr = XmlReader.Create(xml, new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore });
                    xr.MoveToContent();
                    while (!xr.EOF)
                    {
                        if (xr.NodeType == XmlNodeType.Element && xr.LocalName.Equals("netEvent", StringComparison.OrdinalIgnoreCase))
                        {
                            var el = (XElement)XNode.ReadFrom(xr); events++;
                            var ty = el.Descendants().FirstOrDefault(d => d.Name.LocalName.Equals("type", StringComparison.OrdinalIgnoreCase))?.Value.Trim() ?? "?"; types[ty] = types.GetValueOrDefault(ty) + 1;
                            if (el.ToString().Contains("CLASSIFY_DROP", StringComparison.OrdinalIgnoreCase))
                            {
                                drops++; bool m = el.Descendants().Any(d => d.Name.LocalName.Equals("filterId", StringComparison.OrdinalIgnoreCase) && d.Value.Trim() == fid.ToString());
                                if (m) mine++; if (samples.Count < 4) samples.Add((m ? "[OURS] " : "[other] ") + string.Join(" ", el.Descendants().Where(d => !d.HasElements).Select(d => d.Name.LocalName + "=" + d.Value.Trim()).Take(40)));
                            }
                        }
                        else xr.Read();
                    }
                    capDoc.Add($"netEvent elements: {events}; by type: " + string.Join(", ", types.OrderByDescending(k => k.Value).Take(10).Select(k => $"{k.Key}={k.Value}")));
                    capDoc.Add($"CLASSIFY_DROP events: {drops}; attributed to our filter id {fid}: {mine}"); capDoc.AddRange(samples.Select(s => "sample: " + s));
                    Add("drop attribution: at least one CLASSIFY_DROP event carries OUR filter id", mine >= 1, $"events={events} drops={drops} ours={mine}");
                    Add("no CLASSIFY_DROP attributed to a different filter during the window", drops == mine, $"drops={drops} ours={mine}");
                }
            }

            // Removal
            Console.WriteLine("removing the filter...");
            var delRc = Fwp.FwpmFilterDeleteById0(eng.H, fid); doc.Add($"delete filter {fid}: 0x{delRc:X8}");
            bool clean = RollbackExecute(eng.H); removed = clean; eng.Dispose(); eng = null;
            var fl = new List<string>(); bool strict = WaitClean(fl, "independent view after removal", 10, true); foreach (var l in fl) Console.WriteLine("   " + l);
            Add("removal: objects absent, ours=0, count and hash = baseline (independent view)", strict && clean, fl.FirstOrDefault() ?? "");
            var c5 = OutByExe(ws, "C5 after removal: blocked copy -> A", blockedExe, a4, lo4); ctlDoc.Add(c5.detail); Add("C5: the blocked copy connects again after removal", c5.ok, c5.detail);
            var etsAfter = EtwSessions(); { var added = etsAfter.Except(etsBefore).ToArray(); var gone = etsBefore.Except(etsAfter).ToArray(); bool noWfp = !etsAfter.Any(n => n.Contains("wfp", StringComparison.OrdinalIgnoreCase));
                Add("no WFP capture ETW session left (the machine's other ETW sessions change by themselves, so the full list is reported, not required to be equal)", noWfp, $"no 'wfp' session={noWfp}; added since start=[{string.Join(";", added)}]; gone=[{string.Join(";", gone)}]"); }
            var optAfter = ReadEngineOptions(); Add("engine options equal to the start", optAfter.SequenceEqual(optBefore), optAfter.SequenceEqual(optBefore) ? "identical" : "DIFFERENT: " + string.Join(" ", optAfter));
        }
        catch (Exception ex) { Add("EXCEPTION", false, ex.Message); }
        finally
        {
            try { if (eng != null) { RollbackExecute(eng.H); eng.Dispose(); } } catch { }
            if (captureAttempted && !captureStopped) { var s = RunExe("netsh.exe", new[] { "wfp", "capture", "stop" }, 240000, ws); capDoc.Add($"cleanup capture stop: exit={s.exit}"); }
            try { if (wd != null && !wd.P.HasExited) wd.P.Kill(true); } catch { }
            lock (TrackedProcs) foreach (var p in TrackedProcs) { try { if (!p.HasExited) p.Kill(true); } catch { } }
            foreach (var p in TrackedProcs) { try { p.WaitForExit(5000); } catch { } }
            for (int i = 0; i < 10 && Directory.Exists(ws); i++) { try { Directory.Delete(ws, true); } catch { Thread.Sleep(500); } }
        }
        var left = new List<string>(); foreach (var name in new[] { "ProbeApp", "NetServer" }) foreach (var p in Process.GetProcessesByName(name)) left.Add($"{name} pid {p.Id}");
        Add("no ProbeApp/NetServer left; workspace removed", left.Count == 0 && !Directory.Exists(ws), left.Count == 0 ? "clean" : string.Join("; ", left));
        var fin = new List<string>(); bool fclean = WaitClean(fin, "FINAL independent WFP view", 10, true); foreach (var l in fin) Console.WriteLine("   " + l);
        Add("WFP final state clean", fclean, fin.FirstOrDefault() ?? "");

        bool all = checks.Count > 0 && checks.All(c => c.Pass);
        var md = new List<string> { "# 3.2.1 - one Block filter (CONNECT_V4)", "", $"Verdict: **{(all ? "PASS" : "FAIL")}**", "" }; md.AddRange(doc);
        md.Add(""); md.Add("| check | result | detail |"); md.Add("|---|---|---|"); foreach (var c in checks) md.Add($"| {c.Name} | {(c.Pass ? "PASS" : "FAIL")} | {c.Detail.Replace("|", "/")} |");
        md.Add(""); md.Add("## Attempts and controls"); md.AddRange(ctlDoc.Select(l => "- " + l)); md.Add(""); md.Add("## Capture"); md.AddRange(capDoc.Select(l => "- " + l));
        var dir = Path.Combine(root, "artifacts", "findings"); Directory.CreateDirectory(dir); File.WriteAllLines(Path.Combine(dir, "w321-block.md"), md);
        Console.WriteLine($"\nVerdict: {(all ? "PASS" : "FAIL")}   Report: {Path.Combine(dir, "w321-block.md")}");
        return all ? 0 : 1;
    }
}

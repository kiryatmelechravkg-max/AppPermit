// 3.2.2 - FOUR Block filters installed in ONE transaction: outbound v4/v6 (ALE_AUTH_CONNECT) and inbound v4/v6 (ALE_AUTH_RECV_ACCEPT),
// each scoped to the test EXE copy + loopback + one port. Proves W1/W2 for all four cells, W3 (no collateral, incl. an ordinary external connection),
// W4 (clean removal). Report: artifacts\findings\w322-block4.md. Run elevated through tools\wfp-322.ps1.
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Xml;
using System.Xml.Linq;

static partial class Program
{
    static readonly Guid LayerConnectV6 = Guid.Parse("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    static readonly Guid LayerRecvV4 = Guid.Parse("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    static readonly Guid LayerRecvV6 = Guid.Parse("a3b42c97-9f04-4672-b87e-cee9c483257f");
    static readonly Guid CondLocalPort = Guid.Parse("0c1ba1af-5765-453f-af22-a8f791ac775b");

    // Block filter scoped to: app id of a ProbeApp copy under mg-test-wfp-*, remote address = loopback, one port condition (remote port for outbound, local port for inbound).
    static ulong AddBlockFilterEx(IntPtr h, Guid filterKey, Guid layer, string name, string exeDos, bool v6, Guid portCond, ushort port, uint flags = 0, Guid? provider = null, Guid? sublayer = null, IPAddress? remoteV4 = null)
    {
        if (!exeDos.Contains("mg-test-wfp-", StringComparison.OrdinalIgnoreCase) || !exeDos.EndsWith("ProbeApp.exe", StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("refusing: block filter must target a ProbeApp copy under mg-test-wfp-*");
        if (port == 0) throw new InvalidOperationException("refusing: concrete port required");
        var frees = new List<IntPtr>();
        try
        {
            var bytes = Encoding.Unicode.GetBytes(NtPathOf(exeDos) + "\0");
            var data = Marshal.AllocHGlobal(bytes.Length); frees.Add(data); Marshal.Copy(bytes, 0, data, bytes.Length);
            var blobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<ByteBlob0>()); frees.Add(blobPtr); Marshal.StructureToPtr(new ByteBlob0 { size = (uint)bytes.Length, data = data }, blobPtr, false);
            FwpValue0 addr;
            if (v6) { var a16 = Marshal.AllocHGlobal(16); frees.Add(a16); Marshal.Copy(IPAddress.IPv6Loopback.GetAddressBytes(), 0, a16, 16); addr = new FwpValue0 { type = 11, value = (ulong)(long)a16 }; }
            else addr = new FwpValue0 { type = 3, value = remoteV4 == null ? 0x7F000001u : (uint)((remoteV4.GetAddressBytes()[0] << 24) | (remoteV4.GetAddressBytes()[1] << 16) | (remoteV4.GetAddressBytes()[2] << 8) | remoteV4.GetAddressBytes()[3]) };
            int csz = Marshal.SizeOf<FilterCondition0>(); var conds = Marshal.AllocHGlobal(csz * 3); frees.Add(conds);
            Marshal.StructureToPtr(new FilterCondition0 { fieldKey = CondAppId, matchType = 0, conditionValue = new FwpValue0 { type = 12, value = (ulong)(long)blobPtr } }, conds, false);
            Marshal.StructureToPtr(new FilterCondition0 { fieldKey = CondRemoteAddr, matchType = 0, conditionValue = addr }, conds + csz, false);
            Marshal.StructureToPtr(new FilterCondition0 { fieldKey = portCond, matchType = 0, conditionValue = new FwpValue0 { type = 2, value = port } }, conds + 2 * csz, false);
            var pk = Marshal.AllocHGlobal(16); frees.Add(pk); Marshal.Copy((provider ?? ProviderKey).ToByteArray(), 0, pk, 16);
            var nm = Marshal.StringToHGlobalUni(name); frees.Add(nm);
            var f = new Filter0 { filterKey = filterKey, displayData = new DisplayData0 { name = nm }, flags = flags, providerKey = pk, layerKey = layer, subLayerKey = sublayer ?? SublayerKey, weight = new FwpValue0 { type = 0 }, numFilterConditions = 3, filterCondition = conds, action = new Action0 { type = ActionBlock } };
            Check(Fwp.FwpmFilterAdd0(h, ref f, IntPtr.Zero, out var id), "FwpmFilterAdd0(block " + name + ")");
            return id;
        }
        finally { foreach (var p in frees) Marshal.FreeHGlobal(p); }
    }

    static ushort FreePort(IPAddress ip) { var l = new TcpListener(ip, 0); l.Start(); var p = ((IPEndPoint)l.LocalEndpoint).Port; l.Stop(); return (ushort)p; }

    // Blocked-copy listener on a fixed port; an other-process client connects. Returns facts. accepted = listener reported success AND saw the client's endpoint.
    static (bool accepted, string detail) ListenCell(string ws, string label, string exe, IPAddress ip, ushort port, int n)
    {
        var ready = Path.Combine(ws, $"l322-{n}.ready");
        var c = StartExe(exe, new[] { "net", "listen", "--bind", ip.ToString(), "--port", port.ToString(), "--timeout-ms", "9000", "--ready-file", ready }, Path.GetDirectoryName(exe), new() { ["MG_TEST_ROOTS"] = ws });
        for (int i = 0; i < 80 && !File.Exists(ready); i++) Thread.Sleep(100);
        if (!File.Exists(ready)) { try { c.P.Kill(true); } catch { } return (false, $"{label}: listener never became ready: {c.Text.Trim().Replace("\r", "").Replace("\n", " ")}"); }
        string local = "-", err = ""; var sw = Stopwatch.StartNew();
        try { using var cl = new TcpClient(ip.AddressFamily); using var cts = new CancellationTokenSource(4000); cl.ConnectAsync(ip, port, cts.Token).AsTask().GetAwaiter().GetResult(); local = cl.Client.LocalEndPoint?.ToString() ?? "-"; Thread.Sleep(300); }
        catch (Exception e) { err = e.GetType().Name + ": " + e.Message; }
        sw.Stop();
        bool exited = c.P.WaitForExit(14000); if (!exited) { try { c.P.Kill(true); } catch { } } else c.P.WaitForExit(3000);
        var j = LastJson(c.Text); string? ok = J(j, "success"), remote = J(j, "extra", "remote"), perr = J(j, "errorName");
        bool accepted = err == "" && ok == "True" && remote == local;
        return (accepted, $"{label}: listener {Path.GetFileName(Path.GetDirectoryName(exe))}\\ProbeApp on {ip}:{port}; client local={local} client-result={(err == "" ? "connected" : err)} after {sw.ElapsedMilliseconds} ms; listener success={ok} error={perr} saw remote={remote}");
    }

    static string InProcListenerCell(IPAddress ip, ushort port, out bool accepted)
    {
        string local = "-", remote = "-", err = "";
        try
        {
            var l = new TcpListener(ip, port); l.Start();
            try { var acc = l.AcceptTcpClientAsync(); using var cl = new TcpClient(ip.AddressFamily); using var cts = new CancellationTokenSource(4000); cl.ConnectAsync(ip, port, cts.Token).AsTask().GetAwaiter().GetResult(); local = cl.Client.LocalEndPoint?.ToString() ?? "-"; if (!acc.Wait(3000)) err = "listener did not accept"; else remote = acc.Result.Client.RemoteEndPoint?.ToString() ?? "-"; }
            finally { l.Stop(); }
        }
        catch (Exception e) { err = e.GetType().Name + ": " + e.Message; }
        accepted = err == "" && local == remote; return $"in-process listener on {ip}:{port}: client local={local} listener saw={remote} {err}";
    }

    static int Stage322()
    {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) { Console.WriteLine("Run from an elevated PowerShell."); return 2; }
        Console.WriteLine("3.2.2: FOUR Block filters in one transaction (out v4/v6, in v4/v6), test EXE copy only, loopback, one port each. Watchdog 150 s.");
        Console.WriteLine(@"EMERGENCY: powershell -File .\tools\wfp-rollback.ps1 -Execute -StopCapture ; then powershell -File .\tools\cleanup-poc.ps1");
        var checks = new List<Chk>(); var doc = new List<string>(); var capDoc = new List<string>(); var cells = new List<string>();
        void Add(string n, bool p, string d) { checks.Add(new Chk(n, p, d)); Console.WriteLine($"{(p ? "PASS" : "FAIL")}  {n}: {d}"); }
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; Cancelled = true; Console.WriteLine("Ctrl+C: stopping at the next step, cleanup will run"); };

        Baseline = ChildState(out var bn); Thread.Sleep(5000); var b2 = ChildState(out _);
        if (Baseline == null || b2 == null || Baseline.Provider != "absent" || Baseline.Sublayer != "absent" || Baseline.Ours.Count != 0 || b2.KeyHash != Baseline.KeyHash || b2.Total != Baseline.Total)
        { Console.WriteLine("Baseline not clean/stable - stopping, nothing created. " + bn); return 1; }
        doc.Add($"Baseline (stable over 5 s): {Describe(Baseline)}"); Console.WriteLine(doc[^1]);

        var root = RepoRoot(); var ws = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "mg-test-wfp-" + Guid.NewGuid().ToString("N")[..8]);
        Eng? eng = null; Child? wd = null; bool capAttempted = false, capStopped = false;
        var lo4 = IPAddress.Loopback; var lo6 = IPAddress.IPv6Loopback; var ids = new Dictionary<string, ulong>();
        try
        {
            var st0 = RunExe("netsh.exe", new[] { "wfp", "capture", "status" }, 30000); var n0 = string.Join(" ", st0.text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            if (!(st0.exit == 0 && !st0.timedOut && n0.Equals("No capture is in progress.", StringComparison.OrdinalIgnoreCase))) throw new InvalidOperationException("capture state not clearly 'no capture': " + n0);
            var etsBefore = EtwSessions(); var optBefore = ReadEngineOptions();
            var probeDir = FindBinDir(root, "ProbeApp"); var netDir = FindBinDir(root, "NetServer"); if (probeDir == null || netDir == null) throw new InvalidOperationException("build first");
            Directory.CreateDirectory(ws); CopyDir(probeDir, Path.Combine(ws, "blocked")); CopyDir(probeDir, Path.Combine(ws, "control"));
            var blockedExe = Path.Combine(ws, "blocked", "ProbeApp.exe"); var controlExe = Path.Combine(ws, "control", "ProbeApp.exe"); var serverExe = Path.Combine(netDir, "NetServer.exe");
            var a4 = StartServer(serverExe, ws, "127.0.0.1", "a4"); var b4 = StartServer(serverExe, ws, "127.0.0.1", "b4"); var a6 = StartServer(serverExe, ws, "::1", "a6"); var b6 = StartServer(serverExe, ws, "::1", "b6");
            ushort in4 = FreePort(lo4), in6 = FreePort(lo6), inOther4 = FreePort(lo4);
            doc.Add($"Workspace {ws}; out-v4 target port {a4.Port} (other {b4.Port}); out-v6 target port {a6.Port} (other {b6.Port}); inbound v4 listen port {in4} (other {inOther4}); inbound v6 listen port {in6}");
            // External reachability (W3 reference), measured BEFORE any filter
            IPAddress? ext = null; try { ext = Dns.GetHostAddresses("github.com").FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork); } catch { }
            bool ExtIn() { if (ext == null) return false; try { using var c = new TcpClient(); using var cts = new CancellationTokenSource(5000); c.ConnectAsync(ext, 443, cts.Token).AsTask().GetAwaiter().GetResult(); return true; } catch { return false; } }
            (bool ok, string d) ExtBy(string exe) { if (ext == null) return (false, "no external address resolved"); var (x, t, to) = RunExe(exe, new[] { "net", "connect", "--host", ext.ToString(), "--port", "443", "--timeout-ms", "5000" }, 20000, Path.GetDirectoryName(exe), new() { ["MG_TEST_ROOTS"] = ws }); var j = LastJson(t); return (!to && J(j, "success") == "True", $"success={J(j, "success")} err={J(j, "errorName")}"); }
            bool extPre = ExtIn(); var extPreBlocked = ExtBy(blockedExe); doc.Add($"External reference {ext}:443 BEFORE filters: in-process={extPre}; blocked copy: {extPreBlocked.d}");

            // pre-filter controls (all must connect)
            var pre = new List<(string, bool, string)>();
            void P(string n, (bool ok, string d) r) { pre.Add((n, r.ok, r.d)); Add(n, r.ok, r.d); cells.Add(r.d); }
            P("C0 out v4: blocked copy -> A", OutByExe(ws, "pre out4 blocked->A", blockedExe, a4, lo4)); P("C0 out v6: blocked copy -> A6", OutByExe(ws, "pre out6 blocked->A6", blockedExe, a6, lo6));
            { var r = ListenCell(ws, "pre in4 blocked listens", blockedExe, lo4, in4, 1); P("C0 in v4: blocked copy listens, other process connects", (r.accepted, r.detail)); }
            { var r = ListenCell(ws, "pre in6 blocked listens", blockedExe, lo6, in6, 2); P("C0 in v6: blocked copy listens, other process connects", (r.accepted, r.detail)); }
            if (pre.Any(x => !x.Item2)) throw new InvalidOperationException("a pre-filter control failed - no filter was created");

            wd = Spawn("watchdog", Environment.ProcessId.ToString(), "150"); Thread.Sleep(500); if (Cancelled) throw new Exception("cancelled before creating filters");
            eng = new Eng(true);
            Check(Fwp.FwpmTransactionBegin0(eng.H, 0), "transaction begin"); CreateObjects(eng.H);
            ids["out4"] = AddBlockFilterEx(eng.H, Guid.Parse("b1a3c0de-3220-4322-9a22-0000000322a1"), LayerConnectV4, "MG POC 3.2.2 BLOCK out v4", blockedExe, false, CondRemotePort, (ushort)a4.Port);
            ids["out6"] = AddBlockFilterEx(eng.H, Guid.Parse("b1a3c0de-3220-4322-9a22-0000000322a2"), LayerConnectV6, "MG POC 3.2.2 BLOCK out v6", blockedExe, true, CondRemotePort, (ushort)a6.Port);
            ids["in4"] = AddBlockFilterEx(eng.H, Guid.Parse("b1a3c0de-3220-4322-9a22-0000000322a3"), LayerRecvV4, "MG POC 3.2.2 BLOCK in v4", blockedExe, false, CondLocalPort, in4);
            ids["in6"] = AddBlockFilterEx(eng.H, Guid.Parse("b1a3c0de-3220-4322-9a22-0000000322a4"), LayerRecvV6, "MG POC 3.2.2 BLOCK in v6", blockedExe, true, CondLocalPort, in6);
            Check(Fwp.FwpmTransactionCommit0(eng.H), "transaction commit");
            doc.Add("Installed in one transaction: " + string.Join(", ", ids.Select(k => $"{k.Key}={k.Value}")));
            Console.WriteLine(doc[^1]);
            var stIn = ChildState(out var sn); doc.Add("Independent view with the filters: " + (stIn == null ? "n/a " + sn : Describe(stIn)));
            Add("independent process sees exactly 4 filters of ours", stIn != null && stIn.Ours.Count == 4, stIn == null ? "not measurable" : $"ours={stIn.Ours.Count} total={stIn.Total} (baseline {Baseline.Total})");
            var df = Path.Combine(ws, "dump.xml"); DumpTo(df); var dd = new XmlDocument(); dd.Load(df);
            foreach (var kv in ids) { var node = dd.SelectSingleNode($"//*[local-name()='filterId' and text()='{kv.Value}']/parent::*"); var act = node?.SelectSingleNode("*[local-name()='action']/*[local-name()='type']")?.InnerText; var lay = node?.SelectSingleNode("*[local-name()='layerKey']")?.InnerText; Add($"dump: filter {kv.Key} id {kv.Value} is a BLOCK on the expected layer", act == "FWP_ACTION_BLOCK" && lay != null, $"action={act} layer={lay}"); }

            var cab = Path.Combine(ws, "s322.cab"); capAttempted = true; Console.WriteLine("starting netsh wfp capture (max 60 s)...");
            var cs = RunExe("netsh.exe", new[] { "wfp", "capture", "start", "file=" + cab }, 60000, ws); Add("capture started", cs.exit == 0 && !cs.timedOut, $"exit={cs.exit}");

            // W1 + W2 for all four cells
            var o4 = BlockedAttempt(ws, "W1 out v4 blocked copy -> A", blockedExe, a4, lo4); cells.Add(o4.detail); Add("W1 out v4: blocked", o4.blocked, o4.detail);
            var o6 = BlockedAttempt(ws, "W1 out v6 blocked copy -> A6", blockedExe, a6, lo6); cells.Add(o6.detail); Add("W1 out v6: blocked", o6.blocked, o6.detail);
            var i4 = ListenCell(ws, "W1 in v4 blocked copy listens", blockedExe, lo4, in4, 3); cells.Add(i4.detail); Add("W1 in v4: inbound connection to the blocked copy is not accepted", !i4.accepted, i4.detail);
            var i6 = ListenCell(ws, "W1 in v6 blocked copy listens", blockedExe, lo6, in6, 4); cells.Add(i6.detail); Add("W1 in v6: inbound connection to the blocked copy is not accepted", !i6.accepted, i6.detail);
            // controls
            P("C1 out v4: control copy -> A", OutByExe(ws, "ctl out4 control->A", controlExe, a4, lo4)); P("C1 out v6: control copy -> A6", OutByExe(ws, "ctl out6 control->A6", controlExe, a6, lo6));
            P("C2 out v4: other process -> A", OutInProc("ctl out4 other->A", a4, lo4)); P("C2 out v6: other process -> A6", OutInProc("ctl out6 other->A6", a6, lo6));
            P("C3 out v4: blocked copy -> B (other port)", OutByExe(ws, "ctl out4 blocked->B", blockedExe, b4, lo4)); P("C3 out v6: blocked copy -> B6 (other port)", OutByExe(ws, "ctl out6 blocked->B6", blockedExe, b6, lo6));
            { var r = ListenCell(ws, "ctl in4 control copy listens on the filtered port", controlExe, lo4, in4, 5); P("C1 in v4: control copy listens on the same port", (r.accepted, r.detail)); }
            { var r = ListenCell(ws, "ctl in6 control copy listens on the filtered port", controlExe, lo6, in6, 6); P("C1 in v6: control copy listens on the same port", (r.accepted, r.detail)); }
            { var d = InProcListenerCell(lo4, in4, out var ok); cells.Add(d); Add("C2 in v4: other process listens on the same port", ok, d); }
            { var d = InProcListenerCell(lo6, in6, out var ok); cells.Add(d); Add("C2 in v6: other process listens on the same port", ok, d); }
            { var r = ListenCell(ws, "ctl in4 blocked copy listens on another port", blockedExe, lo4, inOther4, 7); P("C3 in v4: blocked copy listens on another port", (r.accepted, r.detail)); }
            var o4b = BlockedAttempt(ws, "W2 out v4 blocked copy, new process -> A", blockedExe, a4, lo4); cells.Add(o4b.detail); Add("W2 out v4: new process still blocked", o4b.blocked, o4b.detail);
            var i6b = ListenCell(ws, "W2 in v6 blocked copy listens, new process", blockedExe, lo6, in6, 8); cells.Add(i6b.detail); Add("W2 in v6: new process still not reachable", !i6b.accepted, i6b.detail);
            // W3 collateral: ordinary external connection while all four filters exist
            bool extDuring = ExtIn(); var extDuringBlocked = ExtBy(blockedExe);
            Add("W3: ordinary external connection (in-process) unaffected while filters exist", extPre ? extDuring : true, $"before={extPre} during={extDuring}" + (extPre ? "" : " (no external connectivity before either: NOT-MEASURED)"));
            Add("W3: blocked copy's external connection unaffected (filters are loopback + one port only)", extPreBlocked.ok ? extDuringBlocked.ok : true, $"before: {extPreBlocked.d}; during: {extDuringBlocked.d}");
            Thread.Sleep(1000);
            var stop = RunExe("netsh.exe", new[] { "wfp", "capture", "stop" }, 240000, ws); capStopped = stop.exit == 0 && !stop.timedOut; Add("capture stopped", capStopped, $"exit={stop.exit}");

            if (File.Exists(cab))
            {
                var ex = Path.Combine(ws, "cap"); Directory.CreateDirectory(ex); RunExe("tar.exe", new[] { "-xf", cab, "-C", ex }, 120000);
                var keep = Path.Combine(root, "artifacts", "wfp"); Directory.CreateDirectory(keep); File.Copy(cab, Path.Combine(keep, "s322-capture.cab"), true);
                var xml = Directory.GetFiles(ex, "*.xml", SearchOption.AllDirectories).FirstOrDefault();
                if (xml == null) Add("drop attribution", false, "NOT-MEASURED: no xml in the capture");
                else
                {
                    var foreignEv = new List<string>(); var perFilter = new Dictionary<string, int>(); int drops = 0; var otherIds = new HashSet<string>(); var layers = new Dictionary<string, string>();
                    using var xr = XmlReader.Create(xml, new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore }); xr.MoveToContent();
                    while (!xr.EOF)
                    {
                        if (xr.NodeType == XmlNodeType.Element && xr.LocalName.Equals("netEvent", StringComparison.OrdinalIgnoreCase))
                        {
                            var el = (XElement)XNode.ReadFrom(xr);
                            if (!el.ToString().Contains("CLASSIFY_DROP", StringComparison.OrdinalIgnoreCase)) continue;
                            drops++; var fidv = el.Descendants().FirstOrDefault(d => d.Name.LocalName.Equals("filterId", StringComparison.OrdinalIgnoreCase))?.Value.Trim() ?? "?";
                            var lay = el.Descendants().FirstOrDefault(d => d.Name.LocalName.Equals("layerId", StringComparison.OrdinalIgnoreCase))?.Value.Trim() ?? "?";
                            var key = ids.FirstOrDefault(k => k.Value.ToString() == fidv).Key; if (key == null) { otherIds.Add(fidv); foreignEv.Add(string.Join(" ", el.Descendants().Where(d => !d.HasElements && !d.Value.StartsWith("FWPM_NET_EVENT_FLAG")).Select(d => d.Name.LocalName + "=" + d.Value.Trim()).Take(60))); } else { perFilter[key] = perFilter.GetValueOrDefault(key) + 1; layers[key] = lay; }
                        }
                        else xr.Read();
                    }
                    capDoc.Add($"CLASSIFY_DROP events: {drops}; per our filter: " + string.Join(", ", ids.Keys.Select(k => $"{k}={perFilter.GetValueOrDefault(k)} (layerId in event: {layers.GetValueOrDefault(k, "-")})")) + (otherIds.Count > 0 ? $"; drops by OTHER filter ids: {string.Join(",", otherIds)}" : ""));
                    foreach (var oid in otherIds)
                    {
                        var node = dd.SelectSingleNode($"//*[local-name()='filterId' and text()='{oid}']/parent::*");
                        capDoc.Add($"foreign filter {oid} in the dump taken after install: " + (node == null ? "NOT in that dump (created/removed after it, or a different object)" : $"name='{node.SelectSingleNode("*[local-name()='displayData']/*[local-name()='name']")?.InnerText}' provider={node.SelectSingleNode("*[local-name()='providerKey']")?.InnerText} layer={node.SelectSingleNode("*[local-name()='layerKey']")?.InnerText} action={node.SelectSingleNode("*[local-name()='action']/*[local-name()='type']")?.InnerText}"));
                    }
                    foreach (var fe in foreignEv.Take(6)) capDoc.Add("foreign drop event: " + fe);
                    bool related = foreignEv.Any(e => e.Contains("mg-test-wfp", StringComparison.OrdinalIgnoreCase) || e.Contains("probeapp", StringComparison.OrdinalIgnoreCase) || e.Contains("127.0.0.1") || e.Contains("::1"));
                    capDoc.Add("foreign drops mention the test EXE or loopback: " + related);
                    foreach (var k in ids.Keys) Add($"drop attribution: {k} has >= 1 CLASSIFY_DROP carrying its own filter id", perFilter.GetValueOrDefault(k) >= 1, $"{perFilter.GetValueOrDefault(k)} event(s), filter id {ids[k]}");
                    Add("no foreign CLASSIFY_DROP related to the test EXE or loopback in the window", !related, otherIds.Count == 0 ? "no foreign drops" : $"{foreignEv.Count} foreign drop event(s) from filter id(s) {string.Join(",", otherIds)}; related to test traffic={related} (details in the Capture section)");
                }
            }
            else Add("capture file exists", false, "missing");

            Console.WriteLine("removing the filters...");
            foreach (var kv in ids) doc.Add($"delete {kv.Key} {kv.Value}: 0x{Fwp.FwpmFilterDeleteById0(eng.H, kv.Value):X8}");
            bool clean = RollbackExecute(eng.H); eng.Dispose(); eng = null;
            var fl = new List<string>(); bool strict = WaitClean(fl, "independent view after removal", 10, true); foreach (var l in fl) Console.WriteLine("   " + l);
            Add("removal: objects absent, ours=0, count and hash = baseline (independent view)", strict && clean, fl.FirstOrDefault() ?? "");
            P("C5 out v4 after removal: blocked copy connects", OutByExe(ws, "C5 out4 blocked->A", blockedExe, a4, lo4)); P("C5 out v6 after removal: blocked copy connects", OutByExe(ws, "C5 out6 blocked->A6", blockedExe, a6, lo6));
            { var r = ListenCell(ws, "C5 in4 blocked copy listens", blockedExe, lo4, in4, 9); P("C5 in v4 after removal: reachable again", (r.accepted, r.detail)); }
            { var r = ListenCell(ws, "C5 in6 blocked copy listens", blockedExe, lo6, in6, 10); P("C5 in v6 after removal: reachable again", (r.accepted, r.detail)); }
            var etsAfter = EtwSessions(); { var added = etsAfter.Except(etsBefore).ToArray(); var gone = etsBefore.Except(etsAfter).ToArray(); bool noWfp = !etsAfter.Any(n => n.Contains("wfp", StringComparison.OrdinalIgnoreCase));
                Add("no WFP capture ETW session left (the machine's other ETW sessions change by themselves, so the full list is reported, not required to be equal)", noWfp, $"no 'wfp' session={noWfp}; added since start=[{string.Join(";", added)}]; gone=[{string.Join(";", gone)}]"); }
            var optAfter = ReadEngineOptions(); Add("engine options equal to the start", optAfter.SequenceEqual(optBefore), optAfter.SequenceEqual(optBefore) ? "identical" : "DIFFERENT: " + string.Join(" ", optAfter));
        }
        catch (Exception ex) { Add("EXCEPTION", false, ex.Message); }
        finally
        {
            try { if (eng != null) { RollbackExecute(eng.H); eng.Dispose(); } } catch { }
            if (capAttempted && !capStopped) { var s = RunExe("netsh.exe", new[] { "wfp", "capture", "stop" }, 240000, ws); capDoc.Add($"cleanup capture stop: exit={s.exit}"); }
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
        var md = new List<string> { "# 3.2.2 - four Block filters in one transaction", "", $"Verdict: **{(all ? "PASS" : "FAIL")}**", "" }; md.AddRange(doc.Select(l => l));
        md.Add(""); md.Add("| check | result | detail |"); md.Add("|---|---|---|"); foreach (var c in checks) md.Add($"| {c.Name} | {(c.Pass ? "PASS" : "FAIL")} | {c.Detail.Replace("|", "/")} |");
        md.Add(""); md.Add("## Cells"); md.AddRange(cells.Select(l => "- " + l)); md.Add(""); md.Add("## Capture"); md.AddRange(capDoc.Select(l => "- " + l));
        var dir = Path.Combine(root, "artifacts", "findings"); Directory.CreateDirectory(dir); File.WriteAllLines(Path.Combine(dir, "w322-block4.md"), md);
        Console.WriteLine($"\nVerdict: {(all ? "PASS" : "FAIL")}   Report: {Path.Combine(dir, "w322-block4.md")}");
        return all ? 0 : 1;
    }
}

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;

namespace AppPermit.Poc;

static class Cmd
{
    static uint? Pol(int id)
    {
        var p = Marshal.AllocHGlobal(16);
        try { for (int i = 0; i < 16; i++) Marshal.WriteByte(p, i, 0); return N.GetProcessMitigationPolicy(N.GetCurrentProcess(), id, p, (UIntPtr)4) ? (uint)Marshal.ReadInt32(p) : null; }
        finally { Marshal.FreeHGlobal(p); }
    }
    static object MitSelf() => new
    {
        pid = Environment.ProcessId, exe = Path.GetFileName(Environment.ProcessPath ?? ""),
        childFlags = Pol(13), extPointFlags = Pol(6), dynCodeFlags = Pol(2), sigFlags = Pol(8), imageLoadFlags = Pol(10),
    };
    static (bool ok, int err, int exit, int pid) SpawnCmdExit7()
    {
        var r = H.Create("cmd.exe /c exit 7", N.CREATE_NO_WINDOW, out var e);
        if (r == null) return (false, e, -1, 0);
        r.WaitExit(15000); int ec = r.ExitCode(); int pid = r.pid; r.Dispose(); return (true, 0, ec, pid);
    }
    static (int exit, string stdout, bool timedOut) Run(string file, string args, int ms = 30000)
    {
        var psi = new ProcessStartInfo(file, args) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        using var p = Process.Start(psi)!; var so = p.StandardOutput.ReadToEndAsync(); var se = p.StandardError.ReadToEndAsync();
        bool done = p.WaitForExit(ms); if (!done) { try { p.Kill(true); } catch { } }
        return (done ? p.ExitCode : -999, (so.Wait(2000) ? so.Result : "") + (se.Wait(2000) ? " ERR:" + se.Result : ""), !done);
    }

    public static int Dispatch(string cmd, Dictionary<string, string> o)
    {
        switch (cmd)
        {
            case "clip-get": H.WriteOut(o, H.ClipGet()); return 0;
            case "clip-set": H.WriteOut(o, H.ClipSet(o["text"])); return 0;
            case "clip-child": // spawn a grandchild (plain CreateProcess via .NET) that does the clipboard op
            {
                var f2 = H.NewOutFor(o); string sub = o["mode"] == "get" ? "clip-get" : "clip-set --text WRITTEN-BY-GRANDCHILD";
                var psi = new ProcessStartInfo(H.Self, $"{sub} --out \"{f2}\"") { UseShellExecute = false, CreateNoWindow = true };
                using var p = Process.Start(psi)!; p.WaitForExit(30000);
                JsonNode? j = null; try { j = JsonNode.Parse(File.ReadAllText(f2)); } catch { }
                H.WriteOut(o, new { grandchildPid = p.Id, grandchildExit = p.ExitCode, grandchild = j }); return 0;
            }
            case "spawn-ps":
            {
                string file, args; switch (o["kind"])
                {
                    case "ole-get": file = "powershell.exe"; args = "-NoProfile -STA -Command \"Add-Type -AssemblyName System.Windows.Forms; $t=[System.Windows.Forms.Clipboard]::GetText(); Write-Output ('TEXT=' + $t)\""; break;
                    case "ps-getclip": file = "powershell.exe"; args = "-NoProfile -STA -Command \"$t=Get-Clipboard -Raw; Write-Output ('TEXT=' + $t)\""; break;
                    default: file = "cmd.exe"; args = "/c \"echo WRITTEN-BY-CLIPEXE| clip\""; break; // clip.exe: Win32 write
                }
                var r = Run(file, args); H.WriteOut(o, new { kind = o["kind"], r.exit, r.stdout, r.timedOut }); return 0;
            }
            case "wmi-child": // create a process through WMI/CIM Win32_Process.Create from inside the job
            {
                var sf = Path.Combine(Path.GetTempPath(), "poc-wmi-" + Guid.NewGuid().ToString("N") + ".ps1");
                File.WriteAllText(sf, "$cl = '\"' + $args[0] + '\" sleep --ms 20000'\n$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine=$cl}\nWrite-Output ('PID=' + $r.ProcessId + ' RC=' + $r.ReturnValue)\n");
                var r2 = Run("powershell.exe", $"-NoProfile -ExecutionPolicy Bypass -File \"{sf}\" \"{H.Self}\""); try { File.Delete(sf); } catch { }
                var m = System.Text.RegularExpressions.Regex.Match(r2.stdout, @"PID=(\d+) RC=(\d+)");
                int pid = m.Success ? int.Parse(m.Groups[1].Value) : 0; int ses = -1; if (pid != 0) N.ProcessIdToSessionId(pid, out ses);
                H.WriteOut(o, new { wmiPid = pid, rc = m.Success ? m.Groups[2].Value : "?", psExit = r2.exit, session = ses, raw = r2.stdout.Trim() });
                Thread.Sleep(int.Parse(o.GetValueOrDefault("hold-ms", "8000"))); return 0;
            }
            case "breakaway": // --flag none|flag : create a child normally or with CREATE_BREAKAWAY_FROM_JOB, report, then hold
            {
                var r = H.Create($"\"{H.Self}\" sleep --ms 20000", N.CREATE_NO_WINDOW | (o["flag"] == "flag" ? N.CREATE_BREAKAWAY : 0), out var e);
                H.WriteOut(o, new { created = r != null, err = e, childPid = r?.pid ?? 0, flag = o["flag"] });
                Thread.Sleep(int.Parse(o.GetValueOrDefault("hold-ms", "8000"))); r?.Kill(); return 0;
            }
            case "race-child":
            {
                var canary = o["canary"]; int ms = int.Parse(o["ms"]);
                long first = 0, firstOkEnd = 0, lastOkStart = 0, lastOkEnd = 0; int ok = 0, fail = 0, lastErr = 0;
                long t0 = Stopwatch.GetTimestamp(); double lim = ms * (double)Stopwatch.Frequency / 1000.0;
                while (Stopwatch.GetTimestamp() - t0 < lim)
                {
                    long s = H.Now(); if (first == 0) first = s;
                    var r = H.ClipGet(1); long e = H.Now();
                    if (r.ok && r.text == canary) { ok++; if (firstOkEnd == 0) firstOkEnd = e; lastOkStart = s; lastOkEnd = e; } else { fail++; lastErr = r.err; }
                    Thread.Yield();
                }
                H.WriteOut(o, new { first, firstOkEnd, lastOkStart, lastOkEnd, ok, fail, lastErr }); return 0;
            }
            case "sleep": Thread.Sleep(int.Parse(o["ms"])); H.WriteOut(o, new { slept = true }); return 0;
            case "spawn-test": { var s = SpawnCmdExit7(); H.WriteOut(o, new { spawned = s.ok, err = s.err, exit = s.exit, mit = MitSelf() }); return 0; }
            case "mit-report": H.WriteOut(o, MitSelf()); return 0;
            case "wait-then-spawn":
            {
                Thread.Sleep(int.Parse(o["after-ms"])); var s = SpawnCmdExit7();
                H.WriteOut(o, new { spawned = s.ok, err = s.err, exit = s.exit, mit = MitSelf() }); return 0;
            }
            case "mit-chain": // run a child image (different file name) that reports its own mitigation policies
            {
                var f2 = H.NewOutFor(o); var psi = new ProcessStartInfo(o["child"], $"mit-report --out \"{f2}\"") { UseShellExecute = false, CreateNoWindow = true };
                string? perr = null; int exit = -1; JsonNode? j = null;
                try { using var p = Process.Start(psi)!; p.WaitForExit(30000); exit = p.ExitCode; } catch (Exception ex) { perr = ex.GetType().Name + ": " + ex.Message; }
                try { j = JsonNode.Parse(File.ReadAllText(f2)); } catch { }
                H.WriteOut(o, new { self = MitSelf(), childExit = exit, childStartError = perr, child = j }); return 0;
            }
            default: Console.Error.WriteLine("unknown command " + cmd); return 2;
        }
    }
}

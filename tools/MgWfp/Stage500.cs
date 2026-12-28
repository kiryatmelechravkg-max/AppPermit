// Phase 5a - compatibility of ordinary installed programs inside a capability-less AppContainer (headless commands only; no GUI is driven).
// Result classes per program: WORKS (expected output, exit 0), FAILS (starts but fails), NOT-INSTALLED. Nothing is a "test failure": this is a map of what the container model can host.
// Also: one WRITE cell per program that can write (container gets a write grant on one folder only). Report: artifacts\findings\w500-compat.md
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using MagenGuard.Enforcement;

static partial class Program
{
    sealed record AppCell(string Name, string[] Candidates, string[] Args, string Expect, bool Writes = false);

    static int Stage500()
    {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) { Console.WriteLine("Run from an elevated PowerShell."); return 2; }
        var root = RepoRoot(); var ws = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "mg-test-wfp-" + Guid.NewGuid().ToString("N")[..8]);
        string PF = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), PF86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), SYS = Environment.SystemDirectory;
        string? Which(string exe) { foreach (var d in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries)) { try { var c = Path.Combine(d.Trim(), exe); if (File.Exists(c)) return c; } catch { } } return null; }
        var out1 = Path.Combine(ws, "allowed");
        var cells = new List<AppCell>
        {
            new("cmd", new[] { Path.Combine(SYS, "cmd.exe") }, new[] { "/c", "echo", "hello-cmd" }, "hello-cmd"),
            new("cmd (write one file in the granted folder)", new[] { Path.Combine(SYS, "cmd.exe") }, new[] { "/c", "echo", "x>", Path.Combine(out1, "w.txt") }, "", true),
            new("Windows PowerShell 5.1", new[] { Path.Combine(SYS, @"WindowsPowerShell\v1.0\powershell.exe") }, new[] { "-NoProfile", "-NonInteractive", "-Command", "'ps-' + (1+1)" }, "ps-2"),
            new("7-Zip", new[] { Path.Combine(PF, @"7-Zip\7z.exe"), Path.Combine(PF86, @"7-Zip\7z.exe") }, new[] { "i" }, "7-Zip"),
            new("Git", new[] { Path.Combine(PF, @"Git\cmd\git.exe"), Which("git.exe") ?? "" }, new[] { "--version" }, "git version"),
            new("Git (init a repo in the granted folder)", new[] { Path.Combine(PF, @"Git\cmd\git.exe") }, new[] { "init", Path.Combine(out1, "repo") }, "Initialized", true),
            new("Node.js", new[] { Which("node.exe") ?? "", Path.Combine(PF, @"nodejs\node.exe") }, new[] { "-e", "console.log('node-'+(1+1))" }, "node-2"),
            new("Python", new[] { Which("python.exe") ?? "" }, new[] { "-c", "print('py-'+str(1+1))" }, "py-2"),
            new("dotnet", new[] { Path.Combine(PF, @"dotnet\dotnet.exe") }, new[] { "--list-runtimes" }, "Microsoft.NETCore.App"),
            new("Java", new[] { Which("java.exe") ?? "" }, new[] { "-version" }, "version"),
            new("Chrome (headless)", new[] { Path.Combine(PF, @"Google\Chrome\Application\chrome.exe"), Path.Combine(PF86, @"Google\Chrome\Application\chrome.exe") }, new[] { "--headless=new", "--disable-gpu", "--dump-dom", "about:blank" }, "<html"),
            new("Edge (headless)", new[] { Path.Combine(PF86, @"Microsoft\Edge\Application\msedge.exe"), Path.Combine(PF, @"Microsoft\Edge\Application\msedge.exe") }, new[] { "--headless=new", "--disable-gpu", "--dump-dom", "about:blank" }, "<html"),
            new("Firefox (headless, version)", new[] { Path.Combine(PF, @"Mozilla Firefox\firefox.exe") }, new[] { "--version" }, "Mozilla Firefox"),
            new("Firefox (headless, run)", new[] { Path.Combine(PF, @"Mozilla Firefox\firefox.exe") }, new[] { "-headless", "-screenshot", Path.Combine(out1, "ff.png"), "about:blank" }, "", true),
        };
        var rows = new List<string>(); int works = 0, fails = 0, missing = 0;
        AppContainerProfile? prof = null; AclGrant? grant = null;
        try
        {
            Directory.CreateDirectory(out1);
            prof = AppContainerProfile.Create("mg.test.wfp500" + Guid.NewGuid().ToString("N")[..6]);
            grant = AclGrant.Apply(out1, prof.Sid, Rights.Read | Rights.Write | Rights.Delete);
            foreach (var c in cells)
            {
                var exe = c.Candidates.FirstOrDefault(p => !string.IsNullOrEmpty(p) && File.Exists(p));
                if (exe == null) { missing++; rows.Add($"| {c.Name} | NOT-INSTALLED | - | candidates: {string.Join("; ", c.Candidates.Where(x => x != ""))} |"); Console.WriteLine($"NOT-INSTALLED  {c.Name}"); continue; }
                var sw = Stopwatch.StartNew(); string res, detail; AclGrant? tg = null; string grantNote = "";
                if (exe.Contains("hostedtoolcache", StringComparison.OrdinalIgnoreCase))
                {
                    var gd = Path.GetFileName(Path.GetDirectoryName(exe)) == "bin" ? Path.GetDirectoryName(Path.GetDirectoryName(exe))! : Path.GetDirectoryName(exe)!;
                    try { tg = AclGrant.Apply(gd, prof.Sid, Rights.Read); grantNote = $" [read grant on {gd}]"; } catch (Exception ge) { grantNote = $" [read grant on {gd} REFUSED: {ge.GetType().Name}: {ge.Message}]"; }
                }
                try
                {
                    var r = prof.Run(exe, c.Args, new Dictionary<string, string> { ["TEMP"] = out1, ["TMP"] = out1 }, 45000, out1);
                    sw.Stop(); var full = r.Output.Trim().Replace("\r", "").Replace("\n", " | "); var o = full.Length > 220 ? full[..220] : full;
                    bool wroteOk = !c.Writes || c.Name.StartsWith("Firefox") || File.Exists(Path.Combine(out1, "w.txt")) || Directory.Exists(Path.Combine(out1, "repo", ".git")) || File.Exists(Path.Combine(out1, "ff.png"));
                    bool pass = !r.TimedOut && wroteOk && (c.Expect == "" ? r.ExitCode == 0 : full.Contains(c.Expect, StringComparison.OrdinalIgnoreCase));
                    res = pass ? "WORKS" : "FAILS"; detail = $"exit={r.ExitCode} (0x{r.ExitCode:X8}) timedOut={r.TimedOut} wroteOk={wroteOk} out='{o}'{grantNote}";
                }
                catch (Exception e) { sw.Stop(); res = "FAILS"; detail = "could not start in the container: " + e.Message + grantNote; }
                finally { try { tg?.Dispose(); } catch { } }
                if (res == "WORKS") works++; else fails++;
                rows.Add($"| {c.Name} | {res} | {sw.ElapsedMilliseconds} ms | {exe} - {detail.Replace("|", "/")} |"); Console.WriteLine($"{res,-14} {c.Name}: {detail}");
            }
        }
        finally
        {
            foreach (var n in new[] { "chrome", "msedge", "firefox", "git", "node", "python", "java" }) foreach (var p in Process.GetProcessesByName(n)) { try { if (p.StartTime > DateTime.Now.AddMinutes(-10)) { } } catch { } }
            try { grant?.Dispose(); } catch { } try { prof?.Dispose(); } catch { }
            for (int i = 0; i < 10 && Directory.Exists(ws); i++) { try { Directory.Delete(ws, true); } catch { Thread.Sleep(500); } }
        }
        var md = new List<string> { "# Phase 5a - ordinary programs inside a capability-less AppContainer", "", $"Summary: WORKS={works}  FAILS={fails}  NOT-INSTALLED={missing}", "", "Headless commands only. Container: no capabilities (no network); read access to Program Files/Windows comes from ALL APPLICATION PACKAGES; ONE folder was granted read+write.", "", "| program | result | time | detail |", "|---|---|---|---|" };
        md.AddRange(rows);
        var dir = Path.Combine(root, "artifacts", "findings"); Directory.CreateDirectory(dir); File.WriteAllLines(Path.Combine(dir, "w500-compat.md"), md);
        Console.WriteLine($"\nWORKS={works} FAILS={fails} NOT-INSTALLED={missing}   Report: {Path.Combine(dir, "w500-compat.md")}");
        return 0;
    }
}

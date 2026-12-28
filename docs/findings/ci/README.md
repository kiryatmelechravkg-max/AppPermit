# Results from GitHub Actions runs (windows-latest = Windows Server 2025, build 26100, runneradmin, ephemeral VM)

Each file is the output of one `run/<stage>` branch run (see `.github/workflows/run-stage.yml`). Files with the same
name from different stages are the LAST run of that stage. These are NOT the user's Windows 11 machine.

| stage | result on the runner | note |
|---|---|---|
| smoke | build OK | |
| phase0 | 15/17 | 2 env-dependent: HKCU Run key missing on the runner; `icacls /remove` does not restore the original ACL representation (explicit vs inherited ACEs) - a REAL design finding: reverting must restore the saved descriptor, not `icacls /remove` |
| appc | 5/6 (after fixing PSModulePath) | the failing row: `wmi-create` launcher could not run (`Invoke-CimMethod` not recognised inside the container on the runner) = NOT MEASURED, not an escape |
| wfp31 | PASS | dynamic provider/sublayer and 4 rollback routes |
| wfp31b | PASS | PERMIT canary |
| wfp320 | PASS | no filters; matrix 16/16; capture works (cab entries have absolute paths: `expand.exe` fails with 0x800700a1, `tar -xf` works) |
| wfp321 | PASS | one BLOCK filter: blocked (WSAEACCES 10013), server saw nothing, controls pass, 2 CLASSIFY_DROP carry our filter id, removal clean, connects again |
| wfp322 | PASS | four BLOCK filters (out/in x v4/v6) in one transaction: all cells blocked, controls, external connection unaffected, per-filter drop attribution, clean removal |
| wfp330 | PASS | W5a: aborted transaction leaves nothing; W5b: dynamic BLOCK filter vanishes when its holder is hard-killed (strict clean, app connects again); W6: PERSISTENT provider/sublayer/BLOCK filter survives its creator's exit, still blocks, is deleted from another process, state back to baseline. NOT tested: reboot, BFE restart, crash mid-commit |
| wfp400 | PASS | AppContainer with internetClient reaches an external IP; one WFP BLOCK (app id = the container's exe, one external IP:443) blocks it; control copy, other process and the same container on port 80 unaffected; 2 drops carry our filter id AND the container package SID; removal restores access. Without the capability the container is denied by itself (10013) |
| compat | 9 works / 3 fail | headless commands in a capability-less AppContainer: cmd, PowerShell 5.1, 7-Zip, Node, Python, Java (after a read grant on their non-standard install dir), dotnet, Edge, Firefox --version WORK. FAIL: Git (MSYS cannot open /dev/null = NUL device), Chrome (Crashpad CreateNamedPipe 0x5, same as on the user's machine), Firefox headless screenshot (timeout, cause not investigated) |
| ipc | PASS | real Windows service (LocalSystem) + named pipe: a standard user can ping/status but set-rule/remove-rule are denied by the service from the caller's token; a standard user cannot create WFP objects directly (0x5); 12 hostile inputs rejected and the service stayed up; end to end admin set-rule -> app blocked -> remove -> app connects; killing the service removes the (dynamic) rule = FAIL-OPEN |

Criteria that were changed after a first run (recorded here on purpose): (1) 3.2.1 id check now uses the independent `netsh wfp show filters` dump
(the child process only reports counts); (2) 3.2.2: a foreign drop is a failure only if it relates to the test EXE or loopback (the runner showed drops by
the Windows "Stealth" filter on inbound internet packets); (3) ETW check: "no wfp session left" instead of equality of the full session list (the OS changes that list by itself).

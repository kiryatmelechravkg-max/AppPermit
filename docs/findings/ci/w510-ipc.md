# Phase 5b - service + IPC proof of concept

Verdict: **PASS**

Pipe SDDL: `unreadable: Method failed with unexpected error code 87.`

| check | result | detail |
|---|---|---|
| baseline: WFP has none of our objects | PASS | provider=absent sublayer=absent ours=0 total=632 |
| test user is a STANDARD user (not in Administrators) | PASS | member of Administrators: False |
| service installed as LocalSystem and its pipe is up | PASS |  SERVICE_NAME: AppPermitPoc TYPE : 10 WIN32_OWN_PROCESS STATE : 4 RUNNING (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN) WIN32_EXIT_CODE : 0 (0x0) SERVICE_EXIT_CODE : 0 (0x0) CHECKPOINT : 0x0 WAIT_HINT : 0x0  |
| T1 admin ping: service sees an elevated administrator, service itself runs as SYSTEM | PASS | {"ok":true,"who":"runnervm8z2it\\runneradmin","sid":"S-1-5-21-1326781838-1725453237-3268527573-500","elevatedAdmin":true,"service":"NT AUTHORITY\\SYSTEM"} |
| T2 standard-user ping: allowed to connect, seen as NOT admin | PASS | raw: {"ok":true,"who":"runnervm8z2it\\mgpoc_user","sid":"S-1-5-21-1326781838-1725453237-3268527573-1003","elevatedAdmin":false,"service":"NT AUTHORITY\\SYSTEM"} |
| T3 standard-user status: allowed | PASS | {"ok":true,"ruleActive":false,"rule":null} |
| T4 standard-user set-rule is DENIED by the service | PASS | {"ok":false,"error":"not authorized: elevated administrator required"} |
| T4b the denied request changed nothing in WFP | PASS | ours=0 provider=absent |
| T5 a standard user cannot create WFP objects directly (no READY, nothing created) | PASS | finished=True output: engine=FAILED begin failed 0x00000005 / provider after=absent |
| T6 hostile input rejected: not json | PASS | {"ok":false,"error":"malformed json"} |
| T6 hostile input rejected: oversize (6000 bytes) | PASS | {"ok":false,"error":"request too large"} |
| T6 hostile input rejected: missing op | PASS | {"ok":false,"error":"missing op"} |
| T6 hostile input rejected: unknown op | PASS | {"ok":false,"error":"unknown op"} |
| T6 hostile input rejected: op is not a string | PASS | {"ok":false,"error":"missing op"} |
| T6 hostile input rejected: deeply nested json | PASS | {"ok":false,"error":"malformed json"} |
| T6 hostile input rejected: non-canonical path (..) | PASS | {"ok":false,"error":"exe must be canonical (no .. or alternate forms)"} |
| T6 hostile input rejected: UNC path | PASS | {"ok":false,"error":"exe must be a local absolute path"} |
| T6 hostile input rejected: outside the allow-list | PASS | {"ok":false,"error":"exe is outside the POC allow-list"} |
| T6 hostile input rejected: port 0 | PASS | {"ok":false,"error":"port out of range"} |
| T6 hostile input rejected: port 70000 | PASS | {"ok":false,"error":"port out of range"} |
| T6 hostile input rejected: port is a string | PASS | {"ok":false,"error":"exe (string) and port (number) required"} |
| T6b service still alive and answering after all hostile input | PASS | {"ok":true,"who":"runnervm8z2it\\runneradmin","sid":"S-1-5-21-1326781838-1725453237-3268527573-500","elevatedAdmin":true,"service":"NT AUTHORITY\\SYSTEM"} |
| T6c hostile input created nothing in WFP | PASS | ours=0 |
| T7 pre: the test app connects to the local server | PASS | {"op":"net.connect","target":"127.0.0.1:63503","success":true,"elapsedMs":28,"pid":10044,"extra":{"local":"127.0.0.1:63516","remote":"127.0.0.1:63503","banner":"OK"}} |
| T7 admin set-rule accepted and applied by the engine | PASS | {"ok":true,"rule":"block C:\\mg-test-wfp-ipc\\blocked\\ProbeApp.exe -> 127.0.0.1:63503","engine":"READY pid=7276 id=79505"} |
| T7b independent WFP view: exactly 1 filter of ours | PASS | ours=1 |
| T7c the app is now blocked (end to end: client -> service -> WFP) | PASS | ok=False err=AccessDenied |
| T7d a standard user can SEE the rule status | PASS | {"ok":true,"ruleActive":true,"rule":"block C:\\mg-test-wfp-ipc\\blocked\\ProbeApp.exe -> 127.0.0.1:63503"} |
| T7e a standard user cannot REMOVE the rule | PASS | reply: {"ok":false,"error":"not authorized: elevated administrator required"}; app still blocked: True |
| T7f admin remove-rule: the app connects again | PASS | reply: {"ok":true}; connects: True |
| T7g after removal WFP is clean (independent view) | PASS | ours=0 provider=absent sublayer=absent |
| T8 pre: rule active and the app is blocked | PASS | set-rule ok=True; app connects=False |
| T8 MEASUREMENT: after the service is killed the dynamic rule is GONE (fail-open: the app is no longer blocked) | PASS | app connects=True; ours=0; service:  SERVICE_NAME: AppPermitPoc TYPE : 10 WIN32_OWN_PROCESS STATE : 1 STOPPED WIN32_EXIT_CODE : 1067 (0x42b) SERVICE_EXIT_CODE : 0 (0x0) CHECKPOINT : 0x0 WAIT_HINT : 0x0  |
| FINAL: WFP clean, service removed, test user removed, folders removed | PASS | provider=absent ours=0 |

## Service log
- 2026-12-28T11:09:20.7650306Z service started as NT AUTHORITY\SYSTEM; wfpExe=D:\a\AppPermit\AppPermit\tools\MgWfp\bin\Debug\net8.0\MgWfp.exe
- 2026-12-28T11:09:36.3111005Z DENIED set-rule from runnervm8z2it\mgpoc_user (S-1-5-21-1326781838-1725453237-3268527573-1003)
- 2026-12-28T11:09:36.8156627Z bad json from runnervm8z2it\runneradmin
- 2026-12-28T11:09:37.0686579Z bad json from runnervm8z2it\runneradmin
- 2026-12-28T11:09:38.8480924Z rule set by runnervm8z2it\runneradmin: block C:\mg-test-wfp-ipc\blocked\ProbeApp.exe -> 127.0.0.1:63503; engine READY pid=7276 id=79505
- 2026-12-28T11:09:39.3096061Z DENIED remove-rule from runnervm8z2it\mgpoc_user (S-1-5-21-1326781838-1725453237-3268527573-1003)
- 2026-12-28T11:09:39.4492816Z rule removed by runnervm8z2it\runneradmin
- 2026-12-28T11:09:40.6165528Z rule set by runnervm8z2it\runneradmin: block C:\mg-test-wfp-ipc\blocked\ProbeApp.exe -> 127.0.0.1:63503; engine READY pid=8084 id=79506

NOT tested: remote (network) pipe clients, service restart/recovery policy, installer, multi-user sessions, interactive UI process talking to the service from a real desktop session, persistent (fail-closed) rules through the service.

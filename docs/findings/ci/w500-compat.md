# Phase 5a - ordinary programs inside a capability-less AppContainer

Summary: WORKS=10  FAILS=4  NOT-INSTALLED=0

Headless commands only. Container: no capabilities (no network); read access to Program Files/Windows comes from ALL APPLICATION PACKAGES; ONE folder was granted read+write.

| program | result | time | detail |
|---|---|---|---|
| cmd | WORKS | 41 ms | C:\Windows\system32\cmd.exe - exit=0 (0x00000000) timedOut=False wroteOk=True out='hello-cmd' |
| cmd (write one file in the granted folder) | WORKS | 25 ms | C:\Windows\system32\cmd.exe - exit=0 (0x00000000) timedOut=False wroteOk=True out='' |
| Windows PowerShell 5.1 | WORKS | 260 ms | C:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe - exit=0 (0x00000000) timedOut=False wroteOk=True out='ps-2' |
| 7-Zip | WORKS | 135 ms | C:\Program Files\7-Zip\7z.exe - exit=0 (0x00000000) timedOut=False wroteOk=True out='7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06 /  /  / Libs: /  0 : 26.06 : C:\Program Files\7-Zip\7z.dll /  / Formats: /  0 C...F..........c.a.m+.. w...0  7z       7z            7 z BC AF ' 1C /  0' |
| Git | FAILS | 51 ms | C:\Program Files\Git\cmd\git.exe - exit=128 (0x00000080) timedOut=False wroteOk=True out='fatal: could not open '/dev/null' for reading and writing: Permission denied' |
| Git (init a repo in the granted folder) | FAILS | 41 ms | C:\Program Files\Git\cmd\git.exe - exit=128 (0x00000080) timedOut=False wroteOk=True out='fatal: could not open '/dev/null' for reading and writing: Permission denied' |
| Node.js | WORKS | 2053 ms | C:\Program Files\nodejs\node.exe - exit=0 (0x00000000) timedOut=False wroteOk=True out='node-2' |
| Python | WORKS | 4918 ms | C:\hostedtoolcache\windows\Python\3.12.10\x64\python.exe - exit=0 (0x00000000) timedOut=False wroteOk=True out='py-2' [read grant on C:\hostedtoolcache\windows\Python\3.12.10\x64] |
| dotnet | WORKS | 430 ms | C:\Program Files\dotnet\dotnet.exe - exit=0 (0x00000000) timedOut=False wroteOk=True out='Microsoft.AspNetCore.App 8.0.6 [C:\Program Files\dotnet\shared\Microsoft.AspNetCore.App] / Microsoft.AspNetCore.App 8.0.22 [C:\Program Files\dotnet\shared\Microsoft.AspNetCore.App] / Microsoft.AspNetCore.App 8.0.34 [C:\P' |
| Java | WORKS | 1356 ms | C:\hostedtoolcache\windows\Java_Temurin-Hotspot_jdk\17.0.21-100000002\x64\bin\java.exe - exit=0 (0x00000000) timedOut=False wroteOk=True out='openjdk version "17.0.21.1" 2026-11-17 / OpenJDK Runtime Environment Temurin-17.0.21.1+2 (build 17.0.21.1+2) / OpenJDK 64-Bit Server VM Temurin-17.0.21.1+2 (build 17.0.21.1+2, mixed mode, sharing)' [read grant on C:\hostedtoolcache\windows\Java_Temurin-Hotspot_jdk\17.0.21-100000002\x64] |
| Chrome (headless) | FAILS | 356 ms | C:\Program Files\Google\Chrome\Application\chrome.exe - exit=-2147483645 (0x80000003) timedOut=False wroteOk=True out='[1228/110547.603:FATAL:third_party\crashpad\crashpad\client\crashpad_client_win.cc:331] Check failed: . CreateNamedPipe: Access is denied. (0x5)' |
| Edge (headless) | WORKS | 3778 ms | C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe - exit=0 (0x00000000) timedOut=False wroteOk=True out='[8444:5552:1228/110547.836:ERROR:components\optimization_guide\core\model_execution\performance_class.cc:115] Edge LLM: Not supported on non Desktop SKU / [8444:5552:1228/110549.662:ERROR:chrome\browser\task_manager\prov' |
| Firefox (headless, version) | WORKS | 2033 ms | C:\Program Files\Mozilla Firefox\firefox.exe - exit=0 (0x00000000) timedOut=False wroteOk=True out='Mozilla Firefox 162.0' |
| Firefox (headless, run) | FAILS | 45006 ms | C:\Program Files\Mozilla Firefox\firefox.exe - exit=57005 (0x0000DEAD) timedOut=True wroteOk=True out='*** You are running in headless mode.' |

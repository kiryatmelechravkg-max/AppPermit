# 3.2.2 - four Block filters in one transaction

Verdict: **PASS**

Baseline (stable over 5 s): provider=absent sublayer=absent filters=614 ours=0 keyhash=522B12E491674C7E
Workspace C:\mg-test-wfp-46d47e6f; out-v4 target port 55995 (other 55996); out-v6 target port 55997 (other 55998); inbound v4 listen port 55999 (other 56001); inbound v6 listen port 56000
External reference 140.82.113.3:443 BEFORE filters: in-process=True; blocked copy: success=True err=
Installed in one transaction: out4=79507, out6=79508, in4=79509, in6=79510
Independent view with the filters: provider=present sublayer=present filters=618 ours=4 keyhash=45A02913733CB7AA
delete out4 79507: 0x00000000
delete out6 79508: 0x00000000
delete in4 79509: 0x00000000
delete in6 79510: 0x00000000

| check | result | detail |
|---|---|---|
| C0 out v4: blocked copy -> A | PASS | pre out4 blocked->A: probe success=True error= banner=OK local=127.0.0.1:56009; server accepts +1, server saw remote=127.0.0.1:56009 -> PASS |
| C0 out v6: blocked copy -> A6 | PASS | pre out6 blocked->A6: probe success=True error= banner=OK local=[::1]:56010; server accepts +1, server saw remote=[::1]:56010 -> PASS |
| C0 in v4: blocked copy listens, other process connects | PASS | pre in4 blocked listens: listener blocked\ProbeApp on 127.0.0.1:55999; client local=127.0.0.1:56011 client-result=connected after 302 ms; listener success=True error= saw remote=127.0.0.1:56011 |
| C0 in v6: blocked copy listens, other process connects | PASS | pre in6 blocked listens: listener blocked\ProbeApp on ::1:56000; client local=[::1]:56012 client-result=connected after 302 ms; listener success=True error= saw remote=[::1]:56012 |
| independent process sees exactly 4 filters of ours | PASS | ours=4 total=618 (baseline 614) |
| dump: filter out4 id 79507 is a BLOCK on the expected layer | PASS | action=FWP_ACTION_BLOCK layer=FWPM_LAYER_ALE_AUTH_CONNECT_V4 |
| dump: filter out6 id 79508 is a BLOCK on the expected layer | PASS | action=FWP_ACTION_BLOCK layer=FWPM_LAYER_ALE_AUTH_CONNECT_V6 |
| dump: filter in4 id 79509 is a BLOCK on the expected layer | PASS | action=FWP_ACTION_BLOCK layer=FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 |
| dump: filter in6 id 79510 is a BLOCK on the expected layer | PASS | action=FWP_ACTION_BLOCK layer=FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 |
| capture started | PASS | exit=0 |
| W1 out v4: blocked | PASS | W1 out v4 blocked copy -> A: success=False errorName=AccessDenied errorCode= msg=An attempt was made to access a socket in a way forbidden by its access permissions. after 141 ms; server accepts +0; raw={"op":"net.connect","target":"127.0.0.1:55995","success":false,"win32Error":10013,"errorName":"AccessDenied","message":"An attempt was made to access a socket in a way forbidden by its access permissions.","elapsedMs":15,"pid":8268} -> BLOCKED (as expected) |
| W1 out v6: blocked | PASS | W1 out v6 blocked copy -> A6: success=False errorName=AccessDenied errorCode= msg=An attempt was made to access a socket in a way forbidden by its access permissions. after 121 ms; server accepts +0; raw={"op":"net.connect","target":"::1:55997","success":false,"win32Error":10013,"errorName":"AccessDenied","message":"An attempt was made to access a socket in a way forbidden by its access permissions.","elapsedMs":16,"pid":9448} -> BLOCKED (as expected) |
| W1 in v4: inbound connection to the blocked copy is not accepted | PASS | W1 in v4 blocked copy listens: listener blocked\ProbeApp on 127.0.0.1:55999; client local=- client-result=OperationCanceledException: The operation was canceled. after 4002 ms; listener success=False error=Timeout saw remote= |
| W1 in v6: inbound connection to the blocked copy is not accepted | PASS | W1 in v6 blocked copy listens: listener blocked\ProbeApp on ::1:56000; client local=- client-result=OperationCanceledException: The operation was canceled. after 4002 ms; listener success=False error=Timeout saw remote= |
| C1 out v4: control copy -> A | PASS | ctl out4 control->A: probe success=True error= banner=OK local=127.0.0.1:56024; server accepts +1, server saw remote=127.0.0.1:56024 -> PASS |
| C1 out v6: control copy -> A6 | PASS | ctl out6 control->A6: probe success=True error= banner=OK local=[::1]:56025; server accepts +1, server saw remote=[::1]:56025 -> PASS |
| C2 out v4: other process -> A | PASS | ctl out4 other->A: in-process client (MgWfp.exe) banner=OK local=127.0.0.1:56026 ; server accepts +1 -> PASS |
| C2 out v6: other process -> A6 | PASS | ctl out6 other->A6: in-process client (MgWfp.exe) banner=OK local=[::1]:56027 ; server accepts +1 -> PASS |
| C3 out v4: blocked copy -> B (other port) | PASS | ctl out4 blocked->B: probe success=True error= banner=OK local=127.0.0.1:56028; server accepts +1, server saw remote=127.0.0.1:56028 -> PASS |
| C3 out v6: blocked copy -> B6 (other port) | PASS | ctl out6 blocked->B6: probe success=True error= banner=OK local=[::1]:56029; server accepts +1, server saw remote=[::1]:56029 -> PASS |
| C1 in v4: control copy listens on the same port | PASS | ctl in4 control copy listens on the filtered port: listener control\ProbeApp on 127.0.0.1:55999; client local=127.0.0.1:56031 client-result=connected after 302 ms; listener success=True error= saw remote=127.0.0.1:56031 |
| C1 in v6: control copy listens on the same port | PASS | ctl in6 control copy listens on the filtered port: listener control\ProbeApp on ::1:56000; client local=[::1]:56032 client-result=connected after 311 ms; listener success=True error= saw remote=[::1]:56032 |
| C2 in v4: other process listens on the same port | PASS | in-process listener on 127.0.0.1:55999: client local=127.0.0.1:56033 listener saw=127.0.0.1:56033  |
| C2 in v6: other process listens on the same port | PASS | in-process listener on ::1:56000: client local=[::1]:56034 listener saw=[::1]:56034  |
| C3 in v4: blocked copy listens on another port | PASS | ctl in4 blocked copy listens on another port: listener blocked\ProbeApp on 127.0.0.1:56001; client local=127.0.0.1:56035 client-result=connected after 301 ms; listener success=True error= saw remote=127.0.0.1:56035 |
| W2 out v4: new process still blocked | PASS | W2 out v4 blocked copy, new process -> A: success=False errorName=AccessDenied errorCode= msg=An attempt was made to access a socket in a way forbidden by its access permissions. after 122 ms; server accepts +0; raw={"op":"net.connect","target":"127.0.0.1:55995","success":false,"win32Error":10013,"errorName":"AccessDenied","message":"An attempt was made to access a socket in a way forbidden by its access permissions.","elapsedMs":14,"pid":6372} -> BLOCKED (as expected) |
| W2 in v6: new process still not reachable | PASS | W2 in v6 blocked copy listens, new process: listener blocked\ProbeApp on ::1:56000; client local=- client-result=OperationCanceledException: The operation was canceled. after 4000 ms; listener success=False error=Timeout saw remote= |
| W3: ordinary external connection (in-process) unaffected while filters exist | PASS | before=True during=True |
| W3: blocked copy's external connection unaffected (filters are loopback + one port only) | PASS | before: success=True err=; during: success=True err= |
| capture stopped | PASS | exit=0 |
| drop attribution: out4 has >= 1 CLASSIFY_DROP carrying its own filter id | PASS | 2 event(s), filter id 79507 |
| drop attribution: out6 has >= 1 CLASSIFY_DROP carrying its own filter id | PASS | 1 event(s), filter id 79508 |
| drop attribution: in4 has >= 1 CLASSIFY_DROP carrying its own filter id | PASS | 3 event(s), filter id 79509 |
| drop attribution: in6 has >= 1 CLASSIFY_DROP carrying its own filter id | PASS | 6 event(s), filter id 79510 |
| no foreign CLASSIFY_DROP related to the test EXE or loopback in the window | PASS | 6 foreign drop event(s) from filter id(s) 79379; related to test traffic=False (details in the Capture section) |
| removal: objects absent, ours=0, count and hash = baseline (independent view) | PASS | independent view after removal: provider=absent sublayer=absent filters=614 ours=0 keyhash=522B12E491674C7E -> clean |
| C5 out v4 after removal: blocked copy connects | PASS | C5 out4 blocked->A: probe success=True error= banner=OK local=127.0.0.1:56045; server accepts +1, server saw remote=127.0.0.1:56045 -> PASS |
| C5 out v6 after removal: blocked copy connects | PASS | C5 out6 blocked->A6: probe success=True error= banner=OK local=[::1]:56046; server accepts +1, server saw remote=[::1]:56046 -> PASS |
| C5 in v4 after removal: reachable again | PASS | C5 in4 blocked copy listens: listener blocked\ProbeApp on 127.0.0.1:55999; client local=127.0.0.1:56048 client-result=connected after 302 ms; listener success=True error= saw remote=127.0.0.1:56048 |
| C5 in v6 after removal: reachable again | PASS | C5 in6 blocked copy listens: listener blocked\ProbeApp on ::1:56000; client local=[::1]:56049 client-result=connected after 312 ms; listener success=True error= saw remote=[::1]:56049 |
| no WFP capture ETW session left (the machine's other ETW sessions change by themselves, so the full list is reported, not required to be equal) | PASS | no 'wfp' session=True; added since start=[]; gone=[Admin_PS_Provider;ECCB175F-1EB2-43DA-BFB5-A8D58A40A4D7] |
| engine options equal to the start | PASS | identical |
| no ProbeApp/NetServer left; workspace removed | PASS | clean |
| WFP final state clean | PASS | FINAL independent WFP view: provider=absent sublayer=absent filters=614 ours=0 keyhash=522B12E491674C7E -> clean |

## Cells
- pre out4 blocked->A: probe success=True error= banner=OK local=127.0.0.1:56009; server accepts +1, server saw remote=127.0.0.1:56009 -> PASS
- pre out6 blocked->A6: probe success=True error= banner=OK local=[::1]:56010; server accepts +1, server saw remote=[::1]:56010 -> PASS
- pre in4 blocked listens: listener blocked\ProbeApp on 127.0.0.1:55999; client local=127.0.0.1:56011 client-result=connected after 302 ms; listener success=True error= saw remote=127.0.0.1:56011
- pre in6 blocked listens: listener blocked\ProbeApp on ::1:56000; client local=[::1]:56012 client-result=connected after 302 ms; listener success=True error= saw remote=[::1]:56012
- W1 out v4 blocked copy -> A: success=False errorName=AccessDenied errorCode= msg=An attempt was made to access a socket in a way forbidden by its access permissions. after 141 ms; server accepts +0; raw={"op":"net.connect","target":"127.0.0.1:55995","success":false,"win32Error":10013,"errorName":"AccessDenied","message":"An attempt was made to access a socket in a way forbidden by its access permissions.","elapsedMs":15,"pid":8268} -> BLOCKED (as expected)
- W1 out v6 blocked copy -> A6: success=False errorName=AccessDenied errorCode= msg=An attempt was made to access a socket in a way forbidden by its access permissions. after 121 ms; server accepts +0; raw={"op":"net.connect","target":"::1:55997","success":false,"win32Error":10013,"errorName":"AccessDenied","message":"An attempt was made to access a socket in a way forbidden by its access permissions.","elapsedMs":16,"pid":9448} -> BLOCKED (as expected)
- W1 in v4 blocked copy listens: listener blocked\ProbeApp on 127.0.0.1:55999; client local=- client-result=OperationCanceledException: The operation was canceled. after 4002 ms; listener success=False error=Timeout saw remote=
- W1 in v6 blocked copy listens: listener blocked\ProbeApp on ::1:56000; client local=- client-result=OperationCanceledException: The operation was canceled. after 4002 ms; listener success=False error=Timeout saw remote=
- ctl out4 control->A: probe success=True error= banner=OK local=127.0.0.1:56024; server accepts +1, server saw remote=127.0.0.1:56024 -> PASS
- ctl out6 control->A6: probe success=True error= banner=OK local=[::1]:56025; server accepts +1, server saw remote=[::1]:56025 -> PASS
- ctl out4 other->A: in-process client (MgWfp.exe) banner=OK local=127.0.0.1:56026 ; server accepts +1 -> PASS
- ctl out6 other->A6: in-process client (MgWfp.exe) banner=OK local=[::1]:56027 ; server accepts +1 -> PASS
- ctl out4 blocked->B: probe success=True error= banner=OK local=127.0.0.1:56028; server accepts +1, server saw remote=127.0.0.1:56028 -> PASS
- ctl out6 blocked->B6: probe success=True error= banner=OK local=[::1]:56029; server accepts +1, server saw remote=[::1]:56029 -> PASS
- ctl in4 control copy listens on the filtered port: listener control\ProbeApp on 127.0.0.1:55999; client local=127.0.0.1:56031 client-result=connected after 302 ms; listener success=True error= saw remote=127.0.0.1:56031
- ctl in6 control copy listens on the filtered port: listener control\ProbeApp on ::1:56000; client local=[::1]:56032 client-result=connected after 311 ms; listener success=True error= saw remote=[::1]:56032
- in-process listener on 127.0.0.1:55999: client local=127.0.0.1:56033 listener saw=127.0.0.1:56033 
- in-process listener on ::1:56000: client local=[::1]:56034 listener saw=[::1]:56034 
- ctl in4 blocked copy listens on another port: listener blocked\ProbeApp on 127.0.0.1:56001; client local=127.0.0.1:56035 client-result=connected after 301 ms; listener success=True error= saw remote=127.0.0.1:56035
- W2 out v4 blocked copy, new process -> A: success=False errorName=AccessDenied errorCode= msg=An attempt was made to access a socket in a way forbidden by its access permissions. after 122 ms; server accepts +0; raw={"op":"net.connect","target":"127.0.0.1:55995","success":false,"win32Error":10013,"errorName":"AccessDenied","message":"An attempt was made to access a socket in a way forbidden by its access permissions.","elapsedMs":14,"pid":6372} -> BLOCKED (as expected)
- W2 in v6 blocked copy listens, new process: listener blocked\ProbeApp on ::1:56000; client local=- client-result=OperationCanceledException: The operation was canceled. after 4000 ms; listener success=False error=Timeout saw remote=
- C5 out4 blocked->A: probe success=True error= banner=OK local=127.0.0.1:56045; server accepts +1, server saw remote=127.0.0.1:56045 -> PASS
- C5 out6 blocked->A6: probe success=True error= banner=OK local=[::1]:56046; server accepts +1, server saw remote=[::1]:56046 -> PASS
- C5 in4 blocked copy listens: listener blocked\ProbeApp on 127.0.0.1:55999; client local=127.0.0.1:56048 client-result=connected after 302 ms; listener success=True error= saw remote=127.0.0.1:56048
- C5 in6 blocked copy listens: listener blocked\ProbeApp on ::1:56000; client local=[::1]:56049 client-result=connected after 312 ms; listener success=True error= saw remote=[::1]:56049

## Capture
- CLASSIFY_DROP events: 18; per our filter: out4=2 (layerId in event: 48), out6=1 (layerId in event: 50), in4=3 (layerId in event: 44), in6=6 (layerId in event: 46); drops by OTHER filter ids: 79379
- foreign filter 79379 in the dump taken after install: NOT in that dump (created/removed after it, or a different object)
- foreign drop event: timeStamp=2026-12-28T04:56:46.547Z ipVersion=FWP_IP_VERSION_V4 ipProtocol=6 localAddrV4=10.1.0.4 remoteAddrV4=140.82.113.23 localPort=49796 remotePort=443 scopeId=0 appId= userId= addressFamily=FWP_AF_INET packageSid= enterpriseId= policyFlags=0 effectiveName= type=FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP filterId=79379 layerId=13 reauthReason=0 originalProfile=0 currentProfile=0 msFwpDirection=MS_FWP_DIRECTION_IN isLoopback=false vSwitchId= vSwitchSourcePort=0 vSwitchDestinationPort=0 item=FWPM_NET_EVENT_INTERNAL_FLAG_FILTER_ORIGIN_SET capabilities= fqbnVersion=0 fqbnName= terminatingFiltersInfo= filterOrigin=Stealth interfaceLuid=1689399699963904 policyAppId= compartmentId=1 processId=0 serviceSids=
- foreign drop event: timeStamp=2026-12-28T04:56:51.456Z ipVersion=FWP_IP_VERSION_V4 ipProtocol=6 localAddrV4=10.1.0.4 remoteAddrV4=140.82.113.23 localPort=49802 remotePort=443 scopeId=0 appId= userId= addressFamily=FWP_AF_INET packageSid= enterpriseId= policyFlags=0 effectiveName= type=FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP filterId=79379 layerId=13 reauthReason=0 originalProfile=0 currentProfile=0 msFwpDirection=MS_FWP_DIRECTION_IN isLoopback=false vSwitchId= vSwitchSourcePort=0 vSwitchDestinationPort=0 item=FWPM_NET_EVENT_INTERNAL_FLAG_FILTER_ORIGIN_SET capabilities= fqbnVersion=0 fqbnName= terminatingFiltersInfo= filterOrigin=Stealth interfaceLuid=1689399699963904 policyAppId= compartmentId=1 processId=0 serviceSids=
- foreign drop event: timeStamp=2026-12-28T04:57:00.772Z ipVersion=FWP_IP_VERSION_V4 ipProtocol=6 localAddrV4=10.1.0.4 remoteAddrV4=20.85.130.105 localPort=49820 remotePort=443 scopeId=0 appId= userId= addressFamily=FWP_AF_INET packageSid= enterpriseId= policyFlags=0 effectiveName= type=FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP filterId=79379 layerId=13 reauthReason=0 originalProfile=0 currentProfile=0 msFwpDirection=MS_FWP_DIRECTION_IN isLoopback=false vSwitchId= vSwitchSourcePort=0 vSwitchDestinationPort=0 item=FWPM_NET_EVENT_INTERNAL_FLAG_FILTER_ORIGIN_SET capabilities= fqbnVersion=0 fqbnName= terminatingFiltersInfo= filterOrigin=Stealth interfaceLuid=1689399699963904 policyAppId= compartmentId=1 processId=0 serviceSids=
- foreign drop event: timeStamp=2026-12-28T04:57:02.287Z ipVersion=FWP_IP_VERSION_V4 ipProtocol=6 localAddrV4=10.1.0.4 remoteAddrV4=140.82.113.22 localPort=49823 remotePort=443 scopeId=0 appId= userId= addressFamily=FWP_AF_INET packageSid= enterpriseId= policyFlags=0 effectiveName= type=FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP filterId=79379 layerId=13 reauthReason=0 originalProfile=0 currentProfile=0 msFwpDirection=MS_FWP_DIRECTION_IN isLoopback=false vSwitchId= vSwitchSourcePort=0 vSwitchDestinationPort=0 item=FWPM_NET_EVENT_INTERNAL_FLAG_FILTER_ORIGIN_SET capabilities= fqbnVersion=0 fqbnName= terminatingFiltersInfo= filterOrigin=Stealth interfaceLuid=1689399699963904 policyAppId= compartmentId=1 processId=0 serviceSids=
- foreign drop event: timeStamp=2026-12-28T04:57:02.619Z ipVersion=FWP_IP_VERSION_V4 ipProtocol=6 localAddrV4=10.1.0.4 remoteAddrV4=140.82.113.21 localPort=49824 remotePort=443 scopeId=0 appId= userId= addressFamily=FWP_AF_INET packageSid= enterpriseId= policyFlags=0 effectiveName= type=FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP filterId=79379 layerId=13 reauthReason=0 originalProfile=0 currentProfile=0 msFwpDirection=MS_FWP_DIRECTION_IN isLoopback=false vSwitchId= vSwitchSourcePort=0 vSwitchDestinationPort=0 item=FWPM_NET_EVENT_INTERNAL_FLAG_FILTER_ORIGIN_SET capabilities= fqbnVersion=0 fqbnName= terminatingFiltersInfo= filterOrigin=Stealth interfaceLuid=1689399699963904 policyAppId= compartmentId=1 processId=0 serviceSids=
- foreign drop event: timeStamp=2026-12-28T04:57:02.619Z ipVersion=FWP_IP_VERSION_V4 ipProtocol=6 localAddrV4=10.1.0.4 remoteAddrV4=140.82.113.21 localPort=49843 remotePort=443 scopeId=0 appId= userId= addressFamily=FWP_AF_INET packageSid= enterpriseId= policyFlags=0 effectiveName= type=FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP filterId=79379 layerId=13 reauthReason=0 originalProfile=0 currentProfile=0 msFwpDirection=MS_FWP_DIRECTION_IN isLoopback=false vSwitchId= vSwitchSourcePort=0 vSwitchDestinationPort=0 item=FWPM_NET_EVENT_INTERNAL_FLAG_FILTER_ORIGIN_SET capabilities= fqbnVersion=0 fqbnName= terminatingFiltersInfo= filterOrigin=Stealth interfaceLuid=1689399699963904 policyAppId= compartmentId=1 processId=0 serviceSids=
- foreign drops mention the test EXE or loopback: False

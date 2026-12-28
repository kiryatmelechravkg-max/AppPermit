# 3.2.1 - one Block filter (CONNECT_V4)

Verdict: **PASS**

Baseline (stable over 5 s): provider=absent sublayer=absent filters=632 ours=0 keyhash=3F1970A27F9C7657
Workspace C:\mg-test-wfp-9b8cacf2; server A (v4) port 50107; server B (v4) port 50108; server A6 (v6) port 50109
Read back from the engine: id=80088 action=0x1001(block)=ok layer=CONNECT_V4=ok our sublayer=ok our provider=ok non-persistent=ok 3 conditions=ok remote=127.0.0.1=ok port=50107=ok appid=blocked copy=ok appid='\device\harddiskvolume3\mg-test-wfp-9b8cacf2\blocked\probeapp.exe'
Independent view with the filter: provider=present sublayer=present filters=633 ours=1 keyhash=A146BC94D015A2CB
Independent `netsh wfp show filters` dump: item with our filter key has filterId=80088, provider={8ab45476-6864-4b0f-ab8a-6a6e4981a4d9}, action=FWP_ACTION_BLOCK; engine-side id from FwpmFilterAdd0 = 80088
delete filter 80088: 0x00000000

| check | result | detail |
|---|---|---|
| C0 pre: blocked copy -> A | PASS | pre blocked->A: probe success=True error= banner=OK local=127.0.0.1:50110; server accepts +1, server saw remote=127.0.0.1:50110 -> PASS |
| C0 pre: control copy -> A | PASS | pre control->A: probe success=True error= banner=OK local=127.0.0.1:50116; server accepts +1, server saw remote=127.0.0.1:50116 -> PASS |
| C0 pre: other process -> A | PASS | pre other->A: in-process client (MgWfp.exe) banner=OK local=127.0.0.1:50117 ; server accepts +1 -> PASS |
| C0 pre: blocked copy -> B | PASS | pre blocked->B: probe success=True error= banner=OK local=127.0.0.1:50118; server accepts +1, server saw remote=127.0.0.1:50118 -> PASS |
| C0 pre: blocked copy -> A6 (IPv6) | PASS | pre blocked->A6: probe success=True error= banner=OK local=[::1]:50119; server accepts +1, server saw remote=[::1]:50119 -> PASS |
| filter read back from the engine is exactly what was meant | PASS | id=80088 action=0x1001(block)=ok layer=CONNECT_V4=ok our sublayer=ok our provider=ok non-persistent=ok 3 conditions=ok remote=127.0.0.1=ok port=50107=ok appid=blocked copy=ok appid='\device\harddiskvolume3\mg-test-wfp-9b8cacf2\blocked\probeapp.exe' |
| independent process sees exactly 1 filter of ours, and its filterId equals the id returned by FwpmFilterAdd0 | PASS | ours count=1 dump filterId=80088 engine id=80088 total=633 (baseline 632; the global count can drift by itself, so only 'ours' is a criterion) |
| capture started | PASS | exit=0 |
| W1: blocked copy cannot connect to A (program error AND server saw nothing) | PASS | W1 blocked copy -> A (filtered cell): success=False errorName=AccessDenied errorCode= msg=An attempt was made to access a socket in a way forbidden by its access permissions. after 121 ms; server accepts +0; raw={"op":"net.connect","target":"127.0.0.1:50107","success":false,"win32Error":10013,"errorName":"AccessDenied","message":"An attempt was made to access a socket in a way forbidden by its access permissions.","elapsedMs":15,"pid":7112} -> BLOCKED (as expected) |
| C1 control copy (same bytes, other path) -> A | PASS | ctl control->A: probe success=True error= banner=OK local=127.0.0.1:50121; server accepts +1, server saw remote=127.0.0.1:50121 -> PASS |
| C2 other process -> A | PASS | ctl other->A: in-process client (MgWfp.exe) banner=OK local=127.0.0.1:50122 ; server accepts +1 -> PASS |
| C3 blocked copy -> B (other port) | PASS | ctl blocked->B: probe success=True error= banner=OK local=127.0.0.1:50123; server accepts +1, server saw remote=127.0.0.1:50123 -> PASS |
| C4 blocked copy over IPv6 -> A6 (v4-only filter) | PASS | ctl blocked->A6: probe success=True error= banner=OK local=[::1]:50124; server accepts +1, server saw remote=[::1]:50124 -> PASS |
| W2: a new process of the blocked copy is blocked again | PASS | W2 blocked copy, new process -> A: success=False errorName=AccessDenied errorCode= msg=An attempt was made to access a socket in a way forbidden by its access permissions. after 124 ms; server accepts +0; raw={"op":"net.connect","target":"127.0.0.1:50107","success":false,"win32Error":10013,"errorName":"AccessDenied","message":"An attempt was made to access a socket in a way forbidden by its access permissions.","elapsedMs":14,"pid":7548} -> BLOCKED (as expected) |
| capture stopped | PASS | exit=0 |
| capture file exists | PASS | 241794 bytes |
| drop attribution: at least one CLASSIFY_DROP event carries OUR filter id | PASS | events=2 drops=2 ours=2 |
| no CLASSIFY_DROP attributed to a different filter during the window | PASS | drops=2 ours=2 |
| removal: objects absent, ours=0, count and hash = baseline (independent view) | PASS | independent view after removal: provider=absent sublayer=absent filters=632 ours=0 keyhash=3F1970A27F9C7657 -> clean |
| C5: the blocked copy connects again after removal | PASS | C5 after removal: blocked copy -> A: probe success=True error= banner=OK local=127.0.0.1:49361; server accepts +1, server saw remote=127.0.0.1:49361 -> PASS |
| no WFP capture ETW session left (the machine's other ETW sessions change by themselves, so the full list is reported, not required to be equal) | PASS | no 'wfp' session=True; added since start=[]; gone=[] |
| engine options equal to the start | PASS | identical |
| no ProbeApp/NetServer left; workspace removed | PASS | clean |
| WFP final state clean | PASS | FINAL independent WFP view: provider=absent sublayer=absent filters=632 ours=0 keyhash=3F1970A27F9C7657 -> clean |

## Attempts and controls
- pre blocked->A: probe success=True error= banner=OK local=127.0.0.1:50110; server accepts +1, server saw remote=127.0.0.1:50110 -> PASS
- pre control->A: probe success=True error= banner=OK local=127.0.0.1:50116; server accepts +1, server saw remote=127.0.0.1:50116 -> PASS
- pre other->A: in-process client (MgWfp.exe) banner=OK local=127.0.0.1:50117 ; server accepts +1 -> PASS
- pre blocked->B: probe success=True error= banner=OK local=127.0.0.1:50118; server accepts +1, server saw remote=127.0.0.1:50118 -> PASS
- pre blocked->A6: probe success=True error= banner=OK local=[::1]:50119; server accepts +1, server saw remote=[::1]:50119 -> PASS
- W1 blocked copy -> A (filtered cell): success=False errorName=AccessDenied errorCode= msg=An attempt was made to access a socket in a way forbidden by its access permissions. after 121 ms; server accepts +0; raw={"op":"net.connect","target":"127.0.0.1:50107","success":false,"win32Error":10013,"errorName":"AccessDenied","message":"An attempt was made to access a socket in a way forbidden by its access permissions.","elapsedMs":15,"pid":7112} -> BLOCKED (as expected)
- ctl control->A: probe success=True error= banner=OK local=127.0.0.1:50121; server accepts +1, server saw remote=127.0.0.1:50121 -> PASS
- ctl other->A: in-process client (MgWfp.exe) banner=OK local=127.0.0.1:50122 ; server accepts +1 -> PASS
- ctl blocked->B: probe success=True error= banner=OK local=127.0.0.1:50123; server accepts +1, server saw remote=127.0.0.1:50123 -> PASS
- ctl blocked->A6: probe success=True error= banner=OK local=[::1]:50124; server accepts +1, server saw remote=[::1]:50124 -> PASS
- W2 blocked copy, new process -> A: success=False errorName=AccessDenied errorCode= msg=An attempt was made to access a socket in a way forbidden by its access permissions. after 124 ms; server accepts +0; raw={"op":"net.connect","target":"127.0.0.1:50107","success":false,"win32Error":10013,"errorName":"AccessDenied","message":"An attempt was made to access a socket in a way forbidden by its access permissions.","elapsedMs":14,"pid":7548} -> BLOCKED (as expected)
- C5 after removal: blocked copy -> A: probe success=True error= banner=OK local=127.0.0.1:49361; server accepts +1, server saw remote=127.0.0.1:49361 -> PASS

## Capture
- capture start: exit=0 timedOut=False
- netEvent elements: 2; by type: FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP=2
- CLASSIFY_DROP events: 2; attributed to our filter id 80088: 2
- sample: [OURS] timeStamp=2026-12-28T04:56:43.562Z item=FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET item=FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET item=FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET item=FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET item=FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET item=FWPM_NET_EVENT_FLAG_APP_ID_SET item=FWPM_NET_EVENT_FLAG_USER_ID_SET item=FWPM_NET_EVENT_FLAG_IP_VERSION_SET item=FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET ipVersion=FWP_IP_VERSION_V4 ipProtocol=6 localAddrV4=127.0.0.1 remoteAddrV4=127.0.0.1 localPort=50120 remotePort=50107 scopeId=0 data=5c006400650076006900630065005c0068006100720064006400690073006b0076006f006c0075006d00650033005c006d0067002d0074006500730074002d007700660070002d00390062003800630061006300660032005c0062006c006f0063006b00650064005c00700072006f00620065006100700070002e006500780065000000 asString=\.d.e.v.i.c.e.\.h.a.r.d.d.i.s.k.v.o.l.u.m.e.3.\.m.g.-.t.e.s.t.-.w.f.p.-.9.b.8.c.a.c.f.2.\.b.l.o.c.k.e.d.\.p.r.o.b.e.a.p.p...e.x.e... userId=S-1-5-21-1326781838-1725453237-3268527573-500 addressFamily=FWP_AF_INET packageSid=S-1-0-0 enterpriseId= policyFlags=0 effectiveName= type=FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP filterId=80088 layerId=48 reauthReason=0 originalProfile=0 currentProfile=0 msFwpDirection=MS_FWP_DIRECTION_OUT isLoopback=true vSwitchId= vSwitchSourcePort=0 vSwitchDestinationPort=0 item=FWPM_NET_EVENT_INTERNAL_FLAG_FILTER_ORIGIN_SET capabilities= fqbnVersion=0 fqbnName=
- sample: [OURS] timeStamp=2026-12-28T04:56:45.793Z item=FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET item=FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET item=FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET item=FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET item=FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET item=FWPM_NET_EVENT_FLAG_APP_ID_SET item=FWPM_NET_EVENT_FLAG_USER_ID_SET item=FWPM_NET_EVENT_FLAG_IP_VERSION_SET item=FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET ipVersion=FWP_IP_VERSION_V4 ipProtocol=6 localAddrV4=127.0.0.1 remoteAddrV4=127.0.0.1 localPort=50125 remotePort=50107 scopeId=0 data=5c006400650076006900630065005c0068006100720064006400690073006b0076006f006c0075006d00650033005c006d0067002d0074006500730074002d007700660070002d00390062003800630061006300660032005c0062006c006f0063006b00650064005c00700072006f00620065006100700070002e006500780065000000 asString=\.d.e.v.i.c.e.\.h.a.r.d.d.i.s.k.v.o.l.u.m.e.3.\.m.g.-.t.e.s.t.-.w.f.p.-.9.b.8.c.a.c.f.2.\.b.l.o.c.k.e.d.\.p.r.o.b.e.a.p.p...e.x.e... userId=S-1-5-21-1326781838-1725453237-3268527573-500 addressFamily=FWP_AF_INET packageSid=S-1-0-0 enterpriseId= policyFlags=0 effectiveName= type=FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP filterId=80088 layerId=48 reauthReason=0 originalProfile=0 currentProfile=0 msFwpDirection=MS_FWP_DIRECTION_OUT isLoopback=true vSwitchId= vSwitchSourcePort=0 vSwitchDestinationPort=0 item=FWPM_NET_EVENT_INTERNAL_FLAG_FILTER_ORIGIN_SET capabilities= fqbnVersion=0 fqbnName=

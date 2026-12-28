# 3.2.0 - preparation (NO filter of any kind created)

Verdict: **PASS**

Baseline (stable over 5 s): provider=absent sublayer=absent filters=632 ours=0 keyhash=8013C2D1219819CC
Workspace: C:\mg-test-wfp-caa487c0 (removed at the end)
PORTS (chosen at run time): IPv4 server A=50103, B=50104; IPv6 server A=50105, B=50106

| check | result | detail |
|---|---|---|
| engine option 'collect net events' readable (before) | PASS | option0=type3:1 |
| ProbeApp.exe and NetServer.exe found in build output | PASS | ProbeApp=D:\a\AppPermit\AppPermit\tests\ProbeApp\bin\Debug\net8.0 NetServer=D:\a\AppPermit\AppPermit\tests\NetServer\bin\Debug\net8.0 |
| two ProbeApp copies are the same bytes | PASS | sha256[..16] blocked=3A53BFABE3ADAD37 control=3A53BFABE3ADAD37 |
| blocked copy runs as its own image | PASS | process image path=C:\mg-test-wfp-caa487c0\blocked\ProbeApp.exe |
| control copy runs as its own image | PASS | process image path=C:\mg-test-wfp-caa487c0\control\ProbeApp.exe |
| app id of the test EXE: API form equals manual NT-path form | PASS | FwpmGetAppIdFromFileName0 rc=0x00000000 api='\device\harddiskvolume3\mg-test-wfp-caa487c0\blocked\probeapp.exe' manual='\device\harddiskvolume3\mg-test-wfp-caa487c0\blocked\probeapp.exe' |
| read-only scan of existing ALE filters completed | PASS | 488 filters at the four layers, 53 non-permit (listed in the report) |
| IPv6 loopback usable | PASS | listener on ::1 works |
| IPv4 outbound: blocked-copy -> server A | PASS | connected, server/listener confirmed the same endpoints |
| IPv4 outbound: control-path copy -> server A | PASS | connected, server/listener confirmed the same endpoints |
| IPv4 outbound: other process -> server A | PASS | connected, server/listener confirmed the same endpoints |
| IPv4 outbound: blocked-copy -> server B (other port) | PASS | connected, server/listener confirmed the same endpoints |
| IPv4 inbound: blocked-copy listens | PASS | connected, server/listener confirmed the same endpoints |
| IPv4 inbound: control-path copy listens | PASS | connected, server/listener confirmed the same endpoints |
| IPv4 inbound: other process listens | PASS | connected, server/listener confirmed the same endpoints |
| IPv4 inbound: blocked-copy listens (second port) | PASS | connected, server/listener confirmed the same endpoints |
| IPv6 outbound: blocked-copy -> server A | PASS | connected, server/listener confirmed the same endpoints |
| IPv6 outbound: control-path copy -> server A | PASS | connected, server/listener confirmed the same endpoints |
| IPv6 outbound: other process -> server A | PASS | connected, server/listener confirmed the same endpoints |
| IPv6 outbound: blocked-copy -> server B (other port) | PASS | connected, server/listener confirmed the same endpoints |
| IPv6 inbound: blocked-copy listens | PASS | connected, server/listener confirmed the same endpoints |
| IPv6 inbound: control-path copy listens | PASS | connected, server/listener confirmed the same endpoints |
| IPv6 inbound: other process listens | PASS | connected, server/listener confirmed the same endpoints |
| IPv6 inbound: blocked-copy listens (second port) | PASS | connected, server/listener confirmed the same endpoints |
| capture started | PASS | exit=0 |
| capture stopped | PASS | exit=0 |
| capture output file exists and is not empty | PASS | C:\mg-test-wfp-caa487c0\s320.cab 239191 bytes |
| capture output parsed | PASS | 190 distinct element names |
| no ETW session left after capture stop | PASS | identical to before |
| no engine option left changed after capture stop | PASS | all options identical to before |
| no ProbeApp/NetServer processes and no tracked process left | PASS | 0 left of 26 processes started |
| workspace folder removed | PASS | C:\mg-test-wfp-caa487c0 |
| ETW sessions equal to the start of the stage | PASS | identical |
| engine options equal to the start of the stage | PASS | identical |
| WFP final state clean (our objects absent, ours=0, count and hash = baseline) | PASS | FINAL independent WFP view: provider=absent sublayer=absent filters=632 ours=0 keyhash=8013C2D1219819CC -> clean |

## Control matrix (no filter installed; every cell must connect)
- IPv4 out blocked->A: probe success=True error= banner=OK local=127.0.0.1:50107; server accepts +1, server saw remote=127.0.0.1:50107 -> PASS
- IPv4 out control->A: probe success=True error= banner=OK local=127.0.0.1:50108; server accepts +1, server saw remote=127.0.0.1:50108 -> PASS
- IPv4 out other-process->A: in-process client (MgWfp.exe) banner=OK local=127.0.0.1:50109 ; server accepts +1 -> PASS
- IPv4 out blocked->B: probe success=True error= banner=OK local=127.0.0.1:50110; server accepts +1, server saw remote=127.0.0.1:50110 -> PASS
- IPv4 in blocked listens: listener blocked\ProbeApp.exe on 127.0.0.1:50111; client local=127.0.0.1:50112 ; listener success=True saw remote=127.0.0.1:50112 -> PASS
- IPv4 in control listens: listener control\ProbeApp.exe on 127.0.0.1:50113; client local=127.0.0.1:50114 ; listener success=True saw remote=127.0.0.1:50114 -> PASS
- IPv4 in other-process listens: in-process listener+client (MgWfp.exe) client local=127.0.0.1:50117 server saw=127.0.0.1:50117  -> PASS
- IPv4 in blocked listens #2: listener blocked\ProbeApp.exe on 127.0.0.1:50118; client local=127.0.0.1:50119 ; listener success=True saw remote=127.0.0.1:50119 -> PASS
- IPv6 out blocked->A: probe success=True error= banner=OK local=[::1]:50120; server accepts +1, server saw remote=[::1]:50120 -> PASS
- IPv6 out control->A: probe success=True error= banner=OK local=[::1]:50121; server accepts +1, server saw remote=[::1]:50121 -> PASS
- IPv6 out other-process->A: in-process client (MgWfp.exe) banner=OK local=[::1]:50122 ; server accepts +1 -> PASS
- IPv6 out blocked->B: probe success=True error= banner=OK local=[::1]:50123; server accepts +1, server saw remote=[::1]:50123 -> PASS
- IPv6 in blocked listens: listener blocked\ProbeApp.exe on ::1:50124; client local=[::1]:50125 ; listener success=True saw remote=[::1]:50125 -> PASS
- IPv6 in control listens: listener control\ProbeApp.exe on ::1:50126; client local=[::1]:50127 ; listener success=True saw remote=[::1]:50127 -> PASS
- IPv6 in other-process listens: in-process listener+client (MgWfp.exe) client local=[::1]:50129 server saw=[::1]:50129  -> PASS
- IPv6 in blocked listens #2: listener blocked\ProbeApp.exe on ::1:50130; client local=[::1]:50131 ; listener success=True saw remote=[::1]:50131 -> PASS

## App identity
- blocked EXE app id (NT path): \device\harddiskvolume3\mg-test-wfp-caa487c0\blocked\probeapp.exe

## Existing ALE filters (read only)
- ALE filters at the four layers: 488. Counts by layer/action: ale_auth_connect_v4 / FWP_ACTION_BLOCK=13; ale_auth_connect_v4 / FWP_ACTION_PERMIT=61; ale_auth_connect_v6 / FWP_ACTION_BLOCK=10; ale_auth_connect_v6 / FWP_ACTION_PERMIT=79; ale_auth_recv_accept_v4 / FWP_ACTION_BLOCK=14; ale_auth_recv_accept_v4 / FWP_ACTION_PERMIT=110; ale_auth_recv_accept_v6 / FWP_ACTION_BLOCK=16; ale_auth_recv_accept_v6 / FWP_ACTION_PERMIT=185
- Filters at those layers whose action is NOT a plain permit: 53. Listed (max 60), NOT interpreted automatically - whether any can match loopback is for review:
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='AppContainerLoopback' | condition fields: FWPM_CONDITION_FLAGS,FWPM_CONDITION_ALE_USER_ID
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_APP_ISOLATION | name='UWP Default Inbound Block Rule' | condition fields: FWPM_CONDITION_ALE_PACKAGE_ID
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Quarantine Default Inbound Block' | condition fields: FWPM_CONDITION_FLAGS
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='MessageQueuing-BlockOthers-Inbound' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block all inbound traffic to SearchProtocolHost' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block all inbound traffic to SearchFilterHost' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block inbound traffic to dmcertinst.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block inbound traffic to deviceenroller.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block inbound traffic to omadmclient.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='WSH Default Inbound Block' | condition fields: FWPM_CONDITION_ALE_USER_ID
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Query User' | condition fields: FWPM_CONDITION_ORIGINAL_PROFILE_ID
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Query User' | condition fields: (none)
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Boot Time Filter' | condition fields: FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE,FWPM_CONDITION_ARRIVAL_TUNNEL_TYPE,FWPM_CONDITION_FLAGS
- fwpm_layer_ale_auth_recv_accept_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Boot Time Filter' | condition fields: FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE,FWPM_CONDITION_ARRIVAL_TUNNEL_TYPE,FWPM_CONDITION_FLAGS
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='AppContainerLoopback' | condition fields: FWPM_CONDITION_FLAGS,FWPM_CONDITION_ALE_USER_ID
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_APP_ISOLATION | name='UWP Default Inbound Block Rule' | condition fields: FWPM_CONDITION_ALE_PACKAGE_ID
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Quarantine Default Inbound Block' | condition fields: FWPM_CONDITION_FLAGS
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='MessageQueuing-BlockOthers-Inbound' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block all inbound traffic to SearchProtocolHost' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block all inbound traffic to SearchFilterHost' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block inbound traffic to dmcertinst.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block inbound traffic to deviceenroller.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block inbound traffic to omadmclient.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='WSH Default Inbound Block' | condition fields: FWPM_CONDITION_ALE_USER_ID
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Query User' | condition fields: FWPM_CONDITION_ORIGINAL_PROFILE_ID
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Query User' | condition fields: (none)
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Boot Time Filter' | condition fields: FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE,FWPM_CONDITION_ARRIVAL_TUNNEL_TYPE,FWPM_CONDITION_FLAGS
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Boot Time Filter' | condition fields: FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE,FWPM_CONDITION_ARRIVAL_TUNNEL_TYPE,FWPM_CONDITION_FLAGS
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Boot Time Filter' | condition fields: FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE,FWPM_CONDITION_ARRIVAL_TUNNEL_TYPE,FWPM_CONDITION_FLAGS
- fwpm_layer_ale_auth_recv_accept_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='Boot Time Filter' | condition fields: FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE,FWPM_CONDITION_ARRIVAL_TUNNEL_TYPE,FWPM_CONDITION_FLAGS
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider={308b401f-3aa1-4444-94b2-2298d7dd312f} | name='Block all outgoing to 168.63.129.16:32526' | condition fields: FWPM_CONDITION_IP_REMOTE_ADDRESS,FWPM_CONDITION_IP_REMOTE_PORT
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider={308b401f-3aa1-4444-94b2-2298d7dd312f} | name='Block all outgoing to 168.63.129.16:80' | condition fields: FWPM_CONDITION_IP_REMOTE_ADDRESS,FWPM_CONDITION_IP_REMOTE_PORT
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider={308b401f-3aa1-4444-94b2-2298d7dd312f} | name='Block all outgoing to 168.63.129.16:8080' | condition fields: FWPM_CONDITION_IP_REMOTE_ADDRESS,FWPM_CONDITION_IP_REMOTE_PORT
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='AppContainerLoopback' | condition fields: FWPM_CONDITION_FLAGS,FWPM_CONDITION_IP_REMOTE_PORT,FWPM_CONDITION_ALE_USER_ID
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='AppContainerLoopback' | condition fields: FWPM_CONDITION_FLAGS,FWPM_CONDITION_ALE_USER_ID
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_APP_ISOLATION | name='UWP Default Outbound Block Rule' | condition fields: FWPM_CONDITION_ALE_PACKAGE_ID
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='MessageQueuing-BlockOthers-Outbound' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block all outbound traffic from SearchFilterHost' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block outbound traffic from dmcertinst.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block outbound traffic from omadmclient.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block outbound traffic from deviceenroller.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='WSH Default Outbound Block' | condition fields: FWPM_CONDITION_ALE_USER_ID
- fwpm_layer_ale_auth_connect_v4 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='BlockGoogleUpdate' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='AppContainerLoopback' | condition fields: FWPM_CONDITION_FLAGS,FWPM_CONDITION_IP_REMOTE_PORT,FWPM_CONDITION_ALE_USER_ID
- fwpm_layer_ale_auth_connect_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='AppContainerLoopback' | condition fields: FWPM_CONDITION_FLAGS,FWPM_CONDITION_ALE_USER_ID
- fwpm_layer_ale_auth_connect_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_APP_ISOLATION | name='UWP Default Outbound Block Rule' | condition fields: FWPM_CONDITION_ALE_PACKAGE_ID
- fwpm_layer_ale_auth_connect_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='MessageQueuing-BlockOthers-Outbound' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block all outbound traffic from SearchFilterHost' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block outbound traffic from dmcertinst.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block outbound traffic from omadmclient.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='Block outbound traffic from deviceenroller.exe' | condition fields: FWPM_CONDITION_ALE_APP_ID
- fwpm_layer_ale_auth_connect_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WSH | name='WSH Default Outbound Block' | condition fields: FWPM_CONDITION_ALE_USER_ID
- fwpm_layer_ale_auth_connect_v6 | action=FWP_ACTION_BLOCK | provider=FWPM_PROVIDER_MPSSVC_WF | name='BlockGoogleUpdate' | condition fields: FWPM_CONDITION_ALE_APP_ID

## netsh wfp capture mechanics
- `netsh wfp capture status` before: exit=0: No capture is in progress. |  | 
- ETW sessions before: 1DSListener ; 8696EAC4-1288-4288-A4EE-49EE431B0AD9 ; Admin_PS_Provider ; CimFSUnionFS-Filter ; CldFltLog ; DefenderApiLoggerLowPriv ; DiagLog ; Diagtrack-Listener ; ECCB175F-1EB2-43DA-BFB5-A8D58A40A4D7 ; EventLog-Application ; EventLog-System ; Eventlog-Security ; FilterMgr-Logger ; MSDTC_TRACE_SESSION ; Mellanox-Kernel ; Microsoft-Windows-ProjFS-Filter-Log ; Microsoft-Windows-Rdp-Graphics-RdpIdd-Trace Trace ; MoUxCoreWorker ; MpWppCoreTracing-20261228-043456-00000003-100000000 Trace ; MpWppTracing-20261228-043457-00000003-fffffffeffffffff Trace ; MpWppUpdateLogging ; NetCfgTrace ; NtfsLog ; ReFSLog ; SHS-12282026-043641-7-1ff ; The command completed successfully. ; UAL_Kernelmode_Provider ; UAL_Usermode_Provider ; UBPM ; UpdateSessionOrchestration ; WdiContextLog ; WiFiSession ; WindowsAzure-GuestAgent-Diagnostic ; WindowsAzure-GuestAgent-Metrics ; WindowsAzure-GuestAgent-Status ; WindowsUpdate_trace_log
- engine options before: option0=type3:1 option1=type3:0 option2=type3:0 option3=type3:0 option4=type3:0 option5=type3:500 option6=error 0x8032001D
- capture start (file=...): exit=0 timedOut=False:  | 
- ETW sessions during capture: new = wfpdiag
- engine options during capture: option0=type3:1 option1=type3:35 option2=type3:0 option3=type3:0 option4=type3:0 option5=type3:500 option6=error 0x8032001D
- activity during capture (v4 out, other process): in-process client (MgWfp.exe) banner=OK local=127.0.0.1:50132 ; server accepts +1 -> PASS
- capture stop: exit=0 timedOut=False:  | 
- tar -xf (expand.exe fails on this cab: entries are stored with absolute paths, 0x800700a1): exit=0 tar.exe: Removing leading drive letter from member names | 
- extracted: s320.etl 327680 bytes
- extracted: s320.xml 4379568 bytes
- s320.xml element tally (top 15): type=12624, item=12614, fieldKey=7692, matchType=4712, conditionValue=4712, dataType=2980, data=2610, asString=2610, flags=2320, name=2206, displayData=2196, description=2196, providerKey=1988, providerData=1982, uint8=1630
- mentions of CLASSIFY_DROP in the capture: 0 (no filter existed, so this stage cannot show drop attribution: NOT MEASURED here)
- ETW sessions after stop: 1DSListener ; 8696EAC4-1288-4288-A4EE-49EE431B0AD9 ; Admin_PS_Provider ; CimFSUnionFS-Filter ; CldFltLog ; DefenderApiLoggerLowPriv ; DiagLog ; Diagtrack-Listener ; ECCB175F-1EB2-43DA-BFB5-A8D58A40A4D7 ; EventLog-Application ; EventLog-System ; Eventlog-Security ; FilterMgr-Logger ; MSDTC_TRACE_SESSION ; Mellanox-Kernel ; Microsoft-Windows-ProjFS-Filter-Log ; Microsoft-Windows-Rdp-Graphics-RdpIdd-Trace Trace ; MoUxCoreWorker ; MpWppCoreTracing-20261228-043456-00000003-100000000 Trace ; MpWppTracing-20261228-043457-00000003-fffffffeffffffff Trace ; MpWppUpdateLogging ; NetCfgTrace ; NtfsLog ; ReFSLog ; SHS-12282026-043641-7-1ff ; The command completed successfully. ; UAL_Kernelmode_Provider ; UAL_Usermode_Provider ; UBPM ; UpdateSessionOrchestration ; WdiContextLog ; WiFiSession ; WindowsAzure-GuestAgent-Diagnostic ; WindowsAzure-GuestAgent-Metrics ; WindowsAzure-GuestAgent-Status ; WindowsUpdate_trace_log
- engine options after stop: option0=type3:1 option1=type3:0 option2=type3:0 option3=type3:0 option4=type3:0 option5=type3:500 option6=error 0x8032001D
- `netsh wfp capture status` after: exit=0: No capture is in progress. |  | 

## Final proof
- FINAL independent WFP view: provider=absent sublayer=absent filters=632 ours=0 keyhash=8013C2D1219819CC -> clean
-   (independent view settled after 0.3 s; exit=0)

## NOT measured in this stage
- Drop events with filter ids (needs a Block filter, so 3.2.1). Whether capture records them on this machine is unknown.
- Behaviour with a filter installed. No Block or Permit filter was created in 3.2.0.

# 3.1b - canary filter proof (ONE filter, PERMIT only, can never match)

Verdict: **PASS**
Baseline (stable over 5 s): provider=absent sublayer=absent filters=632 ours=0 keyhash=A50301DF2523FF12

| case | result |
|---|---|
| B1 create canary, identify by provider, delete by id from ANOTHER session | PASS |
| B2a Abort after provider+sublayer+filter were added | PASS |
| B2b Abort after provider+sublayer, before the filter | PASS |
| B3 hard kill of the process holding the canary | PASS |
| B4 idempotence: rollback with nothing to remove | PASS |
| FINAL state clean (hash = baseline) | PASS |

## B1 create canary, identify by provider, delete by id from ANOTHER session: PASS
- hold child pid 7828: READY
- independent view while held: provider=present sublayer=present filters=633 ours=1 keyhash=191B956C1CC6FFEB -> provider+sublayer present, exactly 1 filter of ours, total = baseline + 1
- inspect: canary_count=1 | canary id=80088 action=0x1002 permit=ok layer=ok sublayer=ok provider=ok non-persistent=ok 3 conditions=ok remote=127.0.0.1=ok port=1=ok appid=nonexistent file=ok appid='\device\harddiskvolume3\mg-test-canary-nonexistent\no-such-program.exe' | canary_ok=True | 
- list mode exit=1: engine=open | provider=present | sublayer=present | filters_total=633 filters_with_id=633 filters_ours=1 | keyhash=191B956C1CC6FFEB | LIST ONLY (no --execute). Nothing changed. | clean=False | 
- execute exit=0: engine=open | provider=present | sublayer=present | filters_total=633 filters_with_id=633 filters_ours=1 | keyhash=191B956C1CC6FFEB | delete filter 80088: 0x00000000 | delete sublayer: 0x00000000 | delete provider: 0x00000000 | after: filters_ours=0 provider=absent sublayer=absent clean=True | 
- filter deleted by id from another session: True
- independent view after delete (holder still alive): provider=absent sublayer=absent filters=632 ours=0 keyhash=A50301DF2523FF12 -> clean
-   (independent view settled after 0.3 s; exit=0)
- independent view after holder killed: provider=absent sublayer=absent filters=632 ours=0 keyhash=A50301DF2523FF12 -> clean
-   (independent view settled after 0.3 s; exit=0)

## B2a Abort after provider+sublayer+filter were added: PASS
- app id route: manual NT path (\device\harddiskvolume3\mg-test-canary-nonexistent\no-such-program.exe); FwpmGetAppIdFromFileName0 returned 0x00000003
- inside transaction: id=80089 action=0x1002 permit=ok layer=ok sublayer=ok provider=ok non-persistent=ok 3 conditions=ok remote=127.0.0.1=ok port=1=ok appid=nonexistent file=ok appid='\device\harddiskvolume3\mg-test-canary-nonexistent\no-such-program.exe'
- creator view after abort: filter lookup 0x80320003 (0x80320003 = not found), provider=absent sublayer=absent
- independent view after abort (handle still open): provider=absent sublayer=absent filters=632 ours=0 keyhash=A50301DF2523FF12 -> clean

## B2b Abort after provider+sublayer, before the filter: PASS
- creator view after abort: provider=absent sublayer=absent
- independent view after abort (handle still open): provider=absent sublayer=absent filters=632 ours=0 keyhash=A50301DF2523FF12 -> clean

## B3 hard kill of the process holding the canary: PASS
- hold child pid 1864: READY
- independent view before kill: provider=present sublayer=present filters=633 ours=1 keyhash=191B956C1CC6FFEB -> provider+sublayer present, exactly 1 filter of ours, total = baseline + 1
- child killed
- independent view after kill: provider=absent sublayer=absent filters=632 ours=0 keyhash=A50301DF2523FF12 -> clean
-   (independent view settled after 0.3 s; exit=0)

## B4 idempotence: rollback with nothing to remove: PASS
- exit=0: engine=open | provider=absent | sublayer=absent | filters_total=632 filters_with_id=632 filters_ours=0 | keyhash=A50301DF2523FF12 | delete sublayer: 0x80320007 | delete provider: 0x80320005 | after: filters_ours=0 provider=absent sublayer=absent clean=True | 
- independent view: provider=absent sublayer=absent filters=632 ours=0 keyhash=A50301DF2523FF12 -> clean
-   (independent view settled after 0.3 s; exit=0)

## FINAL
- FINAL independent view: provider=absent sublayer=absent filters=632 ours=0 keyhash=A50301DF2523FF12 -> clean
-   (independent view settled after 0.3 s; exit=0)

## Filter count context (3.0 dump vs now) - measurements only, no attribution
- now: 2026-12-26 19:19:14; last boot (approx, from uptime): 2026-12-26 19:16:49
- network interfaces that are Up: Ethernet 3 [Ethernet]; Loopback Pseudo-Interface 1 [Loopback]; vEthernet (nat) [Ethernet]
- current dump: 632 filters
- current per providerKey (top 8): fwpm_provider_mpssvc_wf=437, fwpm_provider_mpssvc_wsh=176, fwpm_provider_mpssvc_app_isolation=10, 308b401f-3aa1-4444-94b2-2298d7dd312f=9
- old dump not found: comparison with 3.0 not possible (NOT-MEASURED)

Only a PERMIT filter was created (never a Block filter), in a dynamic session, in our own sublayer. Windows Firewall, BFE and audit policy were not touched.

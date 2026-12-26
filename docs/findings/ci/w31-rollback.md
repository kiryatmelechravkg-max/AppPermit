# 3.1 - rollback proof (dynamic provider+sublayer, no filters)

Verdict: **PASS**
Baseline: provider=absent sublayer=absent filters=632 ours=0 keyhash=FDA28DE95A3E3393

| case | result |
|---|---|
| R1 clean: create, verify, close handle | PASS |
| R2 transaction abort | PASS |
| R3 hard kill of the creating process | PASS |
| R4 hung process + watchdog (30 s) | PASS |
| R5 manual emergency command while a process holds the objects | PASS |
| R6 idempotence: rollback with nothing to remove | PASS |
| FINAL state clean | PASS |

## R1 clean: create, verify, close handle: PASS
- creator view: provider=present sublayer=present
- independent view while open: provider=present sublayer=present filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> objects present, zero filters
- independent view after close: provider=absent sublayer=absent filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> clean
-   (independent view settled after 0.3 s; exit=0)

## R2 transaction abort: PASS
- creator view after abort: provider=absent sublayer=absent
- (visibility from another session DURING the open transaction is not measured: it could block on the transaction lock)
- independent view after abort (handle still open): provider=absent sublayer=absent filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> clean

## R3 hard kill of the creating process: PASS
- hold child pid 8332: READY
- independent view before kill: provider=present sublayer=present filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> objects present, zero filters
- child killed
- independent view after kill: provider=absent sublayer=absent filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> clean
-   (independent view settled after 0.3 s; exit=0)

## R4 hung process + watchdog (30 s): PASS
- hold child pid 5556: READY
- independent view before watchdog: provider=present sublayer=present filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> objects present, zero filters
- watchdog output: watchdog: running rollback | delete sublayer: 0x00000000 | delete provider: 0x00000000 | after: filters_ours=0 provider=absent sublayer=absent clean=True | route=delete-ok | 
- watchdog exit=0
- independent view after watchdog: provider=absent sublayer=absent filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> clean
-   (independent view settled after 0.3 s; exit=0)

## R5 manual emergency command while a process holds the objects: PASS
- hold child pid 9844: READY
- independent view before manual rollback: provider=present sublayer=present filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> objects present, zero filters
- list mode exit=1: engine=open | provider=present | sublayer=present | filters_total=632 filters_with_id=632 filters_ours=0 | keyhash=FDA28DE95A3E3393 | LIST ONLY (no --execute). Nothing changed. | clean=False | 
- wfp-rollback.ps1 -Execute exit=0: engine=open | provider=present | sublayer=present | filters_total=632 filters_with_id=632 filters_ours=0 | keyhash=FDA28DE95A3E3393 | delete sublayer: 0x00000000 | delete provider: 0x00000000 | after: filters_ours=0 provider=absent sublayer=absent clean=True | 
- independent view after manual rollback (holder still alive): provider=absent sublayer=absent filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> clean
-   (independent view settled after 0.3 s; exit=0)
- holder still alive after manual rollback

## R6 idempotence: rollback with nothing to remove: PASS
- exit=0: engine=open | provider=absent | sublayer=absent | filters_total=632 filters_with_id=632 filters_ours=0 | keyhash=FDA28DE95A3E3393 | delete sublayer: 0x80320007 | delete provider: 0x80320005 | after: filters_ours=0 provider=absent sublayer=absent clean=True | 
- independent view: provider=absent sublayer=absent filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> clean
-   (independent view settled after 0.3 s; exit=0)

## FINAL
- FINAL independent view: provider=absent sublayer=absent filters=632 ours=0 keyhash=FDA28DE95A3E3393 -> clean
-   (independent view settled after 0.3 s; exit=0)

No filter was created. Windows Firewall, BFE and audit policy were not touched.

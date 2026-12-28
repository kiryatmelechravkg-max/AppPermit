# 1b identity: cache key and path aliases

Generated 2026-12-28 04:39:32Z.

| check | result |
|---|---|
| same size and same last-write time after a one-byte change | stat key equal: True (151552|639340295458382674) |
| SHA-256 after the change | differs: True |
| path through a junction alias resolves to the real file | True (C:\mg-test-6019a8f484dd4e828d15475a7e9dd12a\app\ProbeApp.exe) |

Meaning: an identity cache keyed by size and modification time is not safe against a replacement that preserves both. Re-hash on every launch, or key the cache on something the file system updates itself (for example the NTFS change journal), never on those two values alone.

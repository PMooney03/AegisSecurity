# Implementation status

Updated 19 December 2026 from commands run on this workstation during Phase 3. Results below are marked verified, failed, or untested. Times are Europe/Dublin.

## Phase 3 verified

- Branch `cursor/phase-1-baseline-d4cb`. Phase 4, acquisition VM, extra scanners, dynamic analysis, and external URL download were not started.
- Dashboard, API, and investigation workflow talk to a worker contract. The local VirtualBox worker is the first implementation. A remote-worker slot is present and is not configured on this development PC. The API no longer constructs `SandboxManager` or calls VBoxManage.
- Investigations persist and display three separate fields: malware verdict, analysis coverage, and infrastructure security status. The numeric score remains supporting detail.
- Incomplete required coverage is inconclusive. Reduced optional coverage cannot produce `no_threats_detected`. A YARA canary match is suspicious, not malicious.
- After API restart at 00:53, startup recovery left `sentinel-analysis` powered off on snapshot `clean` UUID `fa52777c-1ea1-4e7e-bedb-7fe18aa01683` with `nic1` none. `/api/health` reported `recovery_blocked: false`.
- Fresh approved `demo-fixture.py` investigation `INV-0039` completed after coverage was recorded. Malware verdict suspicious, analysis coverage reduced, infrastructure status healthy. YARA completed with detection true and finding count 1. ClamAV completed with no matches. Evidence verified. Snapshot restored. Transfer ISO for `INV-0039` was deleted.
- The investigation page waits until coverage is recorded before showing a final result. Scanner status is shown in plain language. Raw coverage lines are not the main view. Screenshot `media/phase-3/investigation-readable.png` was captured after `INV-0039` loaded.
- Reports for `INV-0039` include malware verdict, analysis coverage, and infrastructure security status. Secrets remained redacted.
- Signature maintenance ran as an offline check. No network adapter was attached. No signature database was downloaded. The recorded limitation is that this development PC cannot refresh signatures without a download, which this phase does not do.
- Historical transfer leftovers remain: `INV-0009.iso`, `INV-0011.iso`, `INV-0012.iso`, `INV-0013.iso`, and the matching inbox folders. `INV-0012\findings.json` was not deleted.
- Defender real-time protection remained enabled. `guest.pass` and `.env` ACLs were not changed.
- Backend pytest: 74 passed. Frontend vitest: 2 passed. Frontend `tsc` and production build passed.

## Phase 2 results that still stand

- Idle preflight fails closed unless the analysis VM is present, powered off, on snapshot `clean`, UUID-matched, unmodified, isolated, and free of an attached evidence medium.
- Crash recovery blocks new sandbox investigations until cleanup and isolation are verified.
- Export validation rejects oversized payloads, missing scanner status, and the empty-content hash.
- Synthetic-only mode rejects unknown uploads and URL fetches with 403. Approved samples are the labelled fixture and current `demo-fixture.py`.
- Guest ClamAV 1.5.4 scans approved fixtures against `/opt/sentinel/clamdb`. Signature files remain dated 4 December 2026.

## Failed or limited

- Restore-failure preservation of the malware verdict was verified with a fake worker in automated tests, not by forcing a live snapshot restore to fail.
- Coverage remains reduced because Gitleaks is unavailable and Bandit skips the guest evidence file name.
- Signature databases were not updated. Guest `/var/lib/clamav/bytecode.cvd` was not refreshed.
- Historical inbox leftovers from December 2026 were not deleted.
- Windows ACLs on `guest.pass` and `.env` were not changed.
- A remote worker was not built.

## Not started

- Acquisition VM, URL download, dynamic analysis, a remote analysis machine, and Phase 4.

## Startup

```powershell
docker compose up -d postgres
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd ..\frontend
npm run dev
```

Sign in with the administrator username and password in `.env`. This development PC accepts only approved harmless fixtures. After a restart, new investigations stay blocked until startup recovery verifies cleanup and isolation.

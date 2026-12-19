# Implementation status

Updated 19 December 2026 from commands run on this workstation during Phase 4. Results below are marked verified, failed, or untested. Times are Europe/Dublin.

## Phase 4 verified

- Branch `cursor/phase-1-baseline-d4cb`. Phase 5, extra scanners, dynamic analysis, public URL download, malware download, unknown-sample execution, Defender changes, isolation weakening, historical-evidence deletion, and ACL changes were not started.
- URL reputation uses local checks only. Confidential URLs are not sent to a third party. Reputation results record `third_party_lookup: false` and `downloaded: false`.
- This development PC accepts only the localhost fixture URL `http://127.0.0.1:8765/demo-fixture.py`. Public internet URLs, LAN destinations, cloud metadata destinations, credentialed URLs, and other localhost paths are rejected with 403. The control-plane API does not download samples.
- A loopback fixture server on port 8765 serves only `/demo-fixture.py`. It returned HTTP 200 during the live check.
- The worker, not the browser or API, fetches the approved localhost fixture after reputation. The fetch refuses redirects and proxies, checks the approved sample hash, and stages the bytes under `data/sandbox/acquisition/<INV>/sample.bin`. URL jobs do not write `original.bin` into the evidence vault.
- Analysis still runs in the offline VM. Export hash match, evidence verification, snapshot restore, and current-job ISO cleanup still apply. After the job, acquisition staging and the current-job ISO are deleted.
- Live public URL `https://example.test/sample.bin` returned 403 and was not downloaded.
- Live localhost fixture investigation `INV-0040` completed. Origin `url`. Malware verdict suspicious, analysis coverage reduced, infrastructure status healthy. SHA-256 `0db7ae564bb55da91ba85c3587793d3d36b581e119f0383b14d5c697578d7b8b`. YARA completed with detection true and finding count 1. Evidence verified. Snapshot restored.
- After `INV-0040`, `INV-0040.iso` was absent, acquisition `sample.bin` was absent, and no `demo-fixture.py` copy appeared in Downloads, Desktop, or Documents. Historical leftovers remain: `INV-0009.iso`, `INV-0011.iso`, `INV-0012.iso`, `INV-0013.iso`, and the matching inbox folders. `INV-0012\findings.json` was not deleted.
- After `INV-0040`, `sentinel-analysis` was powered off, `nic1` none, clipboard and drag-and-drop disabled, USB off, snapshot `clean` UUID `fa52777c-1ea1-4e7e-bedb-7fe18aa01683`, and no evidence medium attached.
- `/api/health` reported PostgreSQL, synthetic-only mode, and `recovery_blocked: false`. Defender real-time protection remained enabled. `guest.pass` and `.env` ACLs were not changed.
- The investigations page was not redesigned. Analysis Lab gained a localhost URL form. Sandbox Control Centre shows that the acquisition VM is absent.
- Backend pytest: 84 passed. Frontend vitest: 2 passed. Frontend `tsc` and production build passed.

## Phase 3 results that still stand

- The dashboard, API, and investigation workflow talk to a worker contract. The local VirtualBox worker is the first implementation. A remote-worker slot is present and is not configured on this development PC.
- Investigations persist and display three separate fields: malware verdict, analysis coverage, and infrastructure security status. The numeric score remains supporting detail.
- Incomplete required coverage is inconclusive. Reduced optional coverage cannot produce `no_threats_detected`. A YARA canary match is suspicious, not malicious.
- Signature maintenance remains an offline check. No network adapter is attached to the analysis VM.

## Failed or limited

- The acquisition VM was not built. A guest that cannot reach the host cannot fetch the required localhost fixture, and giving that guest host or LAN reach would weaken isolation. Public internet sample URLs were not downloaded.
- Acquisition-VM preflight is recorded as not applicable because that VM is absent. Analysis preflight still requires no NIC.
- Coverage remains reduced because Gitleaks is unavailable and Bandit skips the guest evidence file name.
- Signature databases were not updated.
- Historical inbox leftovers from December 2026 were not deleted.
- Windows ACLs on `guest.pass` and `.env` were not changed.
- A remote worker was not built.

## Not started

- Phase 5, dynamic analysis, extra scanners, a remote analysis machine, and arbitrary external URL acquisition.

## Startup

```powershell
docker compose up -d postgres
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd ..\frontend
npm run dev
```

Sign in with the administrator username and password in `.env`. This development PC accepts only approved harmless fixtures and the localhost fixture URL. After a restart, new investigations stay blocked until startup recovery verifies cleanup and isolation.

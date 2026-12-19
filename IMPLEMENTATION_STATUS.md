# Implementation status

Updated 19 December 2026 from commands run on this workstation during Phase 5. Results below are marked verified, failed, or untested. Times are Europe/Dublin.

## Phase 5 verified

- Branch `cursor/phase-1-baseline-d4cb`. Dynamic behaviour checks run only inside `sentinel-analysis`. The Windows host does not execute samples. Only the approved fixture hashes are executed in the guest. Unknown files, malware, public sample downloads, Defender changes, isolation weakening, historical-evidence deletion, and ACL changes were not done.
- Gitleaks was not present on the Windows host or in the analysis VM at the start of this work. Official Gitleaks 8.30.1 for Linux x64 was checksum-verified on the host, then the binary and official default rules were copied into the offline analysis VM. The VM was not given a network adapter. Host Gitleaks remains absent, so submitted content is scanned only inside the guest.
- The clean snapshot was retaken after the guest image changed. Current snapshot `clean` UUID is `3bd19ec6-fc8c-41d5-bbcf-79d5a80efa79`. After restore, guest Gitleaks reported `8.30.1` and `/opt/sentinel/bin/gitleaks.toml` was present. `nic1` remained `none`.
- Live approved `demo-fixture.py` investigation `INV-0044` completed. SHA-256 `0db7ae564bb55da91ba85c3587793d3d36b581e119f0383b14d5c697578d7b8b`. Malware verdict suspicious, analysis coverage reduced, infrastructure status healthy. Evidence hash verified. Snapshot restored.
- Gitleaks 8.30.1 ran inside the guest for `INV-0044`: available true, executed true, status completed, duration 608 ms, detection false, finding count 0. A separate guest diagnostic copied the same approved fixture into the offline VM and confirmed Gitleaks scanned those bytes. The fixture token is a labelled placeholder whose entropy is below the official AWS rule threshold, so Gitleaks reported no leak. SENTINEL's built-in secrets scanner still recorded the cloud-key pattern.
- Dynamic check for `INV-0044` completed in the guest: exit code 0, host execution false, network sockets 0, work directory removed, finding `DYN-QUIET`. Correlation `BEHAV-STATIC-001` matched.
- After `INV-0044`, current-job ISO media was absent. Historical leftovers remain: `INV-0009`, `INV-0011`, `INV-0012`, `INV-0013`, and the matching ISO files.
- `/api/health` reported PostgreSQL, synthetic-only mode, and `recovery_blocked: false`. Sandbox preflight passed, including no NIC and recorded snapshot identity. Defender real-time protection remained enabled. `guest.pass` and `.env` ACLs were not changed.
- Dashboard, investigation page, and reports show behaviour, reliability notes, and the physical-disk fact.
- Backend pytest: 92 passed. Frontend vitest: 2 passed. Frontend `tsc` and production build passed.

## Phase 4 results that still stand

- URL reputation uses local checks only. Confidential URLs are not sent to a third party. This development PC accepts only the localhost fixture URL `http://127.0.0.1:8765/demo-fixture.py`. Public internet URLs are rejected. The control-plane API does not download samples.
- The worker fetches the approved localhost fixture after reputation, checks the approved hash, and deletes acquisition staging after the job.

## Failed or limited

- The acquisition VM was not built. A guest that cannot reach the host cannot fetch the required localhost fixture, and giving that guest host or LAN reach would weaken isolation.
- Coverage remains reduced because Bandit is not installed in the analysis VM. After the guest scan uses the original `.py` filename, Bandit is reported unavailable instead of skipped.
- Trivy was not installed.
- Signature databases were not updated.
- Historical inbox leftovers from December 2026 were not deleted.
- Windows ACLs on `guest.pass` and `.env` were not changed.
- A remote worker was not built.

## Not started

- Acquisition VM construction, Trivy, public URL acquisition, signature-database download, and a remote analysis machine.

## Startup

```powershell
docker compose up -d postgres
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd ..\frontend
npm run dev
```

Sign in with the administrator username and password in `.env`. This development PC accepts only approved harmless fixtures and the localhost fixture URL. After a restart, new investigations stay blocked until startup recovery verifies cleanup and isolation.

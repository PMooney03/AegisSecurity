# Implementation status

Updated 19 December 2026 from commands run on this workstation during Phase 1.1. Results below are marked verified, failed, or untested. Times are Europe/Dublin.

## Phase 1.1 verified

- Branch `cursor/phase-1-baseline-d4cb`. Phase 2, acquisition VM, extra scanners, dynamic analysis, and external URL download were not started.
- ClamAV 1.5.4 is present in the guest. Direct scans of approved `demo-fixture.py` and the labelled fixture against `/opt/sentinel/clamdb` returned OK. Live sandbox exports recorded `clamscan` as available, executed, completed, detection false. Signature files are dated 4 December 2026 and ClamAV warned they are older than 7 days.
- Each sandbox export now records scanner availability, execution, completion, detection, timeout or failure, finding count, duration, and a redacted error. The investigation page, coverage record, and reports show that status.
- The first ten-run attempt `INV-0016` to `INV-0022` failed closed with “Sandbox export hash does not match the original evidence”. Boots succeeded. The cause was a leftover guest `findings.json` whose evidence hash was the empty-content digest. The guest agent now deletes stale findings, waits for a non-empty evidence file, and writes atomically. The host re-runs the guest agent and accepts only an export whose SHA-256 matches the original evidence.
- After that fix, ten consecutive fresh `demo-fixture.py` investigations completed: `INV-0024` through `INV-0033`. All ten used `fresh=true`, started new investigations, booted on the first attempt, restored snapshot `clean` UUID `fa52777c-1ea1-4e7e-bedb-7fe18aa01683`, kept isolation, and deleted the transfer ISO and findings copy. Duration 82.6 to 115.1 seconds, average 97.2 seconds. Boot wait 55 to 69 seconds. Retries: 0.
- Submit of `demo-fixture.py` reused an existing investigation because SHA-256 `0db7ae564bb55da91ba85c3587793d3d36b581e119f0383b14d5c697578d7b8b` already belonged to a completed real investigation. At the time of the original report that match was `INV-0012`. After later completed runs, reuse returns the newest matching completed investigation. Failed, cancelled, and blocked investigations are not reused. **Request fresh analysis** and `?fresh=true` start a new investigation.
- `203.0.113.50` is classified as documentation. Documentation and special-purpose IPv4 and IPv6 ranges are checked before private. Regression tests cover TEST-NET-1/2/3, `2001:db8::/32`, broadcast, reserved, shared, benchmark, loopback, link-local, multicast, and public addresses.
- Metadata-only inventory on 19 December 2026 00:27 did not open, hash, parse, execute, or delete unknown files. Historical ISOs `INV-0009`, `INV-0011`, `INV-0012`, and `INV-0013` remain. Cleanup is proposed and waiting for approval.
- `data/sandbox/guest.pass`, `.env`, and `data/keys` are gitignored and untracked. Leak scans of source, reports, logs, and live `INV-0036` API/report responses found no secret values. Windows ACLs still grant `BUILTIN\Users` modify on `guest.pass` and `.env`.
- Authenticated dashboard E2E on `http://127.0.0.1:5173`: invalid sign-in showed “Invalid username or password”; valid sign-in reached Command Centre; Submit without fresh reused the current completed hash match; **Request fresh analysis** queued `INV-0036`, which then showed progress, findings, scanner coverage, and the documentation IP; the HTML report downloaded; unknown upload showed the synthetic-only rejection under Submit. After `INV-0036` completed, a later Submit without fresh reused `INV-0036`.
- After `INV-0036` and the later dashboard checks, `sentinel-analysis` was powered off, NICs none, clipboard/drag-and-drop/USB off, no shared folders, current state unmodified, snapshot `clean` UUID `fa52777c-1ea1-4e7e-bedb-7fe18aa01683`. Defender real-time protection remained enabled.
- Backend pytest: 41 passed. Frontend vitest: 2 passed. Frontend `tsc` and production build passed.

## Phase 1 results that still stand

- Synthetic-only mode rejects unknown uploads and URL fetches with 403. Approved samples are the labelled fixture and current `demo-fixture.py`.
- Preflight fails closed if snapshot identity or current VM state does not match `clean`.
- Guest readiness requires Guest Additions and the guest service. The manager retries a failed boot up to three times after restoring `clean`. Isolation was not weakened.
- Host YARA, ClamAV, Bandit, and Gitleaks remain absent from the Windows PATH. Guest YARA 4.5.0 is present.

## Failed or limited

- Intermittent Hyper-V boot stalls from Phase 1 were not reproduced in the ten-run series. The stall cause is not fully removed. Retries remain in place.
- Guest `/var/lib/clamav/bytecode.cvd` is 0 bytes, so the system ClamAV database failed to load. freshclam and external signature download were not used. Readable `main.cvd` and `daily.cvd` were copied to `/opt/sentinel/clamdb`. Signatures were not updated.
- Guest `sentinel` cannot sudo without a password, so the system ClamAV database was not repaired in place.
- Coverage remains reduced because Gitleaks is unavailable and Bandit skips `evidence.bin`.
- Historical inbox leftovers from December 2026 were not deleted.

## Not started

- Acquisition VM, URL download, dynamic analysis, worker-contract split, crash-block recovery, four-way malware verdict, and prompt-injection fixtures.

## Startup

```powershell
docker compose up -d postgres
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd ..\frontend
npm run dev
```

Sign in with the administrator username and password in `.env`. This development PC accepts only approved harmless fixtures.

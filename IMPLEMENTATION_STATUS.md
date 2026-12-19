# Implementation status

Updated 19 December 2026 from commands run on this workstation during Phase 2. Results below are marked verified, failed, or untested. Times are Europe/Dublin.

## Phase 2 verified

- Branch `cursor/phase-1-baseline-d4cb`. Phase 3, acquisition VM, extra scanners, dynamic analysis, and external URL download were not started.
- Idle preflight now fails closed unless the analysis VM is present, powered off, on snapshot `clean`, UUID-matched, unmodified, isolated, and free of an attached evidence medium. Missing VM state fails closed. The system disk is not treated as evidence media.
- After API restart at 00:38, startup recovery powered off `sentinel-analysis` if needed, restored snapshot `clean` UUID `fa52777c-1ea1-4e7e-bedb-7fe18aa01683`, preserved historical inbox leftovers, re-ran preflight, and unblocked investigations. `/api/health` reported `recovery_blocked: false`.
- Historical transfer leftovers remain: `INV-0009.iso`, `INV-0011.iso`, `INV-0012.iso`, `INV-0013.iso`, the matching inbox folders, and `INV-0012\findings.json`. Recovery recorded those names as preserved and did not delete them.
- Crash recovery blocks new sandbox investigations until cleanup and isolation are verified. Queued sandbox jobs stay queued while recovery is blocked. Hash reuse of a completed investigation is unchanged.
- Export validation rejects oversized payloads, NUL bytes, unknown fields, missing scanner status, the empty-content hash `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`, and a hash that does not match the original evidence. Findings titles, evidence, descriptions, scanner errors, and export errors are redacted.
- AI commentary treats the question and guest findings as delimited untrusted data. The model has no tools. Claims without real finding IDs are dropped. Instruction-like commentary is discarded. `/api/ai/ask` still returns `overrides_findings: false`.
- The first live fresh scan after the new leftover-media check, `INV-0037`, failed closed because the current job ISO was treated as interrupted transfer media. That check now ignores only the current job’s transfer files. Idle preflight still fails if any other non-historical leftover remains.
- After that fix, fresh `demo-fixture.py` investigation `INV-0038` completed. Evidence verified, snapshot restored after 1 boot attempt in 55 seconds, YARA detected `Sentinel_Canary_Suspicious`, ClamAV completed with detection false, coverage reduced. Transfer ISO and findings copy for `INV-0038` were deleted. Historical leftovers remained.
- Unknown upload of `note.txt` returned 403 with the synthetic-only rejection. Defender real-time protection remained enabled. `guest.pass` and `.env` ACLs were not changed and still grant `BUILTIN\Users` modify.
- After `INV-0038`, the VM was powered off, evidence port empty, `nic1` none, clipboard/drag-and-drop/USB off, snapshot `clean`.
- Backend pytest: 62 passed. Frontend vitest: 2 passed. Frontend `tsc` and production build passed.
- Authenticated dashboard checks on `http://127.0.0.1:5173` showed crash-recovery healthy, mandatory preflight controls passed, `INV-0038` completed with redacted findings, and the synthetic-only upload rejection.

## Phase 1.1 results that still stand

- Synthetic-only mode rejects unknown uploads and URL fetches with 403. Approved samples are the labelled fixture and current `demo-fixture.py`.
- Guest ClamAV 1.5.4 scans approved fixtures against `/opt/sentinel/clamdb`. Signature files remain dated 4 December 2026 and were not downloaded.
- Hash reuse returns the newest completed investigation with the same SHA-256 unless `fresh=true`. Failed, cancelled, and blocked investigations are not reused.
- `203.0.113.50` is classified as documentation.
- Host YARA, ClamAV, Bandit, and Gitleaks remain absent from the Windows PATH. Guest YARA 4.5.0 is present.
- `data/sandbox/guest.pass`, `.env`, and `data/keys` remain gitignored and untracked.

## Failed or limited

- `INV-0037` failed closed on the first Phase 2 leftover-media check. The current-job ISO is now ignored only during that job. Idle leftover media still fails closed.
- Live dirty-crash states such as a running VM or attached evidence ISO were verified with harmless fixtures, not by crashing the live analysis VM.
- Intermittent Hyper-V boot stalls were not reproduced. Retries remain in place.
- Guest `/var/lib/clamav/bytecode.cvd` is still 0 bytes. Guest scans continue to use `/opt/sentinel/clamdb`. Signatures were not updated.
- Coverage remains reduced because Gitleaks is unavailable and Bandit skips `evidence.bin`.
- Historical inbox leftovers from December 2026 were not deleted.
- Windows ACLs on `guest.pass` and `.env` were not changed.

## Not started

- Acquisition VM, URL download, dynamic analysis, worker-contract split, four-way malware verdict, scanner/signature updates, and Phase 3.

## Startup

```powershell
docker compose up -d postgres
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd ..\frontend
npm run dev
```

Sign in with the administrator username and password in `.env`. This development PC accepts only approved harmless fixtures. After a restart, new investigations stay blocked until startup recovery verifies cleanup and isolation.

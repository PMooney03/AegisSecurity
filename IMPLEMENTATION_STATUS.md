# Implementation status

Updated 18 December 2026 from commands run on this workstation during Phase 1. Results below are marked verified, failed, or untested.

## Phase 1 verified

- No overlapping analysis VM, API, or worker process was running before Phase 1 VM work. `sentinel-analysis` was powered off.
- Synthetic-only development mode is enforced in the API and the worker. Unknown uploads and external URL fetches return 403. Approved paths remain **Run labelled fixture** and `demo-fixture.py`. The labelled synthetic fixture is also accepted by hash.
- Live API rejections on 18 December 2026: unknown upload 403, URL intake 403. `/api/health` reported `synthetic_only: true`.
- Snapshot identity is checked against the recorded UUID and against whether the current VM state still matches `clean`. Before restore, live preflight failed closed because the current state differed from the snapshot, even though the snapshot name and UUID matched.
- After `VBoxManage snapshot restore clean`, live preflight passed: VM present, snapshot `clean`, UUID `3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45`, current state unmodified, NICs none, no shared folders, clipboard/drag-and-drop/USB off.
- Guest readiness now requires Guest Additions **and** the guest service before findings are copied. Successful isolated boots reached Guest Additions 7.2.4 and `VBoxService`. Hung boots never reached those services.
- Intermittent boot stalls were observed under Hyper-V NEM. Two boots hung after early kernel start and read about 96 MiB. Two other boots reached login. The manager retries a failed boot up to three times after restoring `clean`.
- Host built-in scanners completed on `demo-fixture.py` and the labelled synthetic fixture. Secrets were redacted. Host YARA, ClamAV, Bandit, and Gitleaks were unavailable.
- Guest YARA 4.5.0 and ClamAV 1.5.4 are present. A live guest scan of current `demo-fixture.py` returned hash `0db7ae564bb55da91ba85c3587793d3d36b581e119f0383b14d5c697578d7b8b`, one YARA canary finding `Sentinel_Canary_Suspicious`, and no extra `0x117:$canary:` finding.
- `INV-0014` labelled fixture completed on the host. Reports verified. Raw fixture token absent.
- `INV-0015` submitted the labelled synthetic fixture through the sandbox path. It completed, evidence hash verified, reports verified, snapshot restored, and the Phase 1 ISO plus findings copy were deleted.
- After those jobs the VM was powered off, isolation flags were unchanged, snapshot identity matched, and Defender real-time protection remained enabled.
- Backend pytest: 35 passed. Frontend vitest: 2 passed.

## Measured earlier results that still stand

1,000-file seeded fixture set `synthetic-2026-1000`, external scanners not included, duration 4.269 seconds, 234.24 files/second:

| Task | TP | FP | TN | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Secrets | 150 | 0 | 850 | 0 | 1.0 | 1.0 | 1.0 |
| Static indicators | 100 | 0 | 900 | 0 | 1.0 | 1.0 | 1.0 |
| Extension mismatch | 50 | 0 | 950 | 0 | 1.0 | 1.0 | 1.0 |

These figures describe that fixture set and these rules. They are not a field measurement of malware detection.

## Failed or incomplete

- A fresh API Submit of current `demo-fixture.py` reused completed `INV-0012` because the SHA-256 already existed. That reuse did not start a new VM job. The current demo file was still scanned in the guest through a direct manager run.
- Guest `sentinel` cannot `sudo` without a password, so guest GRUB or cloud-init leftovers were not edited.
- ClamAV completion is not listed in the sandbox export. Guest `clamscan` is installed. Live exports for the inert fixtures contained no ClamAV finding and no export error.
- The network scanner classified `203.0.113.50` as private. That address is documentation TEST-NET-3.
- Historical evidence ISOs `INV-0009`, `INV-0011`, `INV-0012`, and `INV-0013` remain under `data\sandbox\inbox\`. Phase 1 cleanup removed only this phase's transfer files.

## Not tested or not started

- Acquisition VM, URL download, dynamic analysis, worker-contract split, crash-block recovery, four-way malware verdict, and prompt-injection fixtures. Those are later phases.
- Gitleaks, Trivy, Semgrep, and Bandit were not installed.
- Playwright signed-in UI automation was not run. Analysis Lab copy was updated; signed-in behaviour was verified through the API.
- Host YARA/ClamAV remain absent from the Windows PATH.
- Repeating an upload of a completed hash still returns the existing investigation.

## Startup

```powershell
docker compose up -d postgres
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd ..\frontend
npm run dev
```

Sign in with the administrator username and password in `.env`. This development PC accepts only approved harmless fixtures.

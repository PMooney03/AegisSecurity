# Implementation status

Updated 21 December 2026, Europe/Dublin. This development PC remains synthetic-only, limited, still in progress, and not production-ready. Results below are marked verified, failed, or untested.

## Current workstation state

These notes supersede older Phase 6 and Phase 11 scanner, signature, and leftover lines later in this file.

- Optional host scanners stay absent on Windows. Guest scanners run inside offline `AegisSecurity`.
- YARA, ClamAV 1.5.4, Bandit 1.9.4, and Gitleaks 8.30.1 are installed in the guest.
- Semgrep 1.190.0 is installed in the guest with a local offline rule file. A Submit scan adapter is wired. Submit scan `INV-0079` recorded Semgrep 1.190.0 as completed on a normal VM scan. Semgrep positive detection is not verified.
- Trivy 0.77.0 is installed in the guest with a local vulnerability database. `INV-0073` (`quiet-negative.py`) completed with Trivy status completed and finding count 0. That quiet result is not positive detection verification.
- ClamAV databases were refreshed from verified offline CVD media in `data/sandbox/updates`. Guest `clamscan` reported daily 28218 dated 21 December 2026 and did not print the older-than-7-days warning.
- A later guest-only scan of the standard harmless EICAR test string reported `Eicar-Test-Signature FOUND`. The test string was not written on the Windows host. No malware was downloaded.
- Historical inbox leftovers and the stored evidence folders for `INV-0009`, `INV-0011`, `INV-0012`, and `INV-0013` were deleted. Later reports and investigations remain.
- Current `clean` snapshot UUID is `a78cfd7d-27a6-4c8c-b309-612b462b6bbe`. The VM ends powered off with `nic1` none.
- Analysis Lab and Command Centre guest health rows are last recorded investigation results, not a live boot. After Submit scan `INV-0079`, the last recorded ClamAV row is daily 28218 dated 21 December 2026 and was not marked stale.
- After Submit scan `INV-0079`, last recorded Semgrep health is completed for version 1.190.0. Semgrep positive detection is not verified.
- Phase 10 remote analysis and the acquisition VM were not built on this PC.

## Phase 11 verified

- Branch `cursor/phase-1-baseline-d4cb`. Changes are local and uncommitted. No push and no pull request. Phase 6–9 changes were kept.
- `/api/health` now reports operator status, recovery, scanner availability, and coverage limitations. A reachable API is not treated as ready analysis, and a recorded binary or version is not detection verification.
- Development defaults stay localhost, local worker, and synthetic-only. Unknown samples remain rejected even if `SENTINEL_SYNTHETIC_ONLY` is set false outside production.
- The header, Command Centre, Analysis Lab, and Sandbox pages show blocked, limited, or unavailable status when recovery, the VM path, scanners, or coverage are not ready.
- Quiet analysis with reduced coverage stays inconclusive.
- Live checks at Phase 11: `/api/health` reported degraded, synthetic-only true, recovery unblocked, host scanners unavailable, Semgrep and Trivy unrecorded. Unknown upload returned 403. Public URL `https://example.test/sample.bin` returned 403. Labelled fixture `INV-0068` completed with verdict suspicious, coverage reduced, infrastructure not applicable. Later guest installs of Trivy and Semgrep are recorded in **Current workstation state**.
- Backend pytest: 141 passed. Frontend vitest: 3 passed. Frontend `tsc` and production build passed.
- See the Phase 11 report for remaining gaps.

## Phase 9 verified

- Branch `cursor/phase-1-baseline-d4cb`. Changes are local and uncommitted. No push and no pull request. Phase 6–8 changes were kept.
- Findings and guest behaviour are mapped from the on-disk ATT&CK subset `2026.2`. Mapping modules do not query MITRE or any external intelligence service.
- Secrets map to `T1552.001`. PowerShell strings map to `T1059.001`. Quiet guest behaviour does not invent execution or network techniques. Canary and signature hits stay unmapped, with notes.
- Local IOC matching uses the on-disk library only. Guest exports now keep `intel_refs`, so VM investigations can match that library.
- Live checks: `INV-0061` labelled mapping and local IOC match; `INV-0063` quiet with no techniques; `INV-0065` inspect `T1036`; `INV-0066` demo mapping, quiet behaviour, and local IOC match; `INV-0067` Gitleaks canary detected, redacted, and mapped to `T1552.001`. Each VM run restored `clean`.
- `INV-0062` recorded demo mappings but dropped guest `intel_refs`. `INV-0064` recorded the built-in secret and `T1552.001`, but guest Gitleaks was unavailable after a version timeout. Both records were left unchanged.
- Backend pytest: 137 passed. Frontend vitest: 2 passed. Frontend `tsc` and production build passed.

## Phase 8 verified

- Branch `cursor/phase-1-baseline-d4cb`. Changes are local and uncommitted. No push and no pull request. Phase 6 changes were kept.
- Guest Gitleaks readiness now retries and records a specific failure reason. A missing or unusable guest binary still fails the investigation closed.
- A failed sandbox job now records snapshot restore and infrastructure status after recovery.
- Host labelled scanning uses the original Python filename, so Bandit is reported unavailable on this PC instead of skipped as non-Python.
- A skipped scanner is recorded as not executed.
- Live checks: preflight passed, unknown upload rejected, public URL rejected, `INV-0058` Gitleaks canary detected and redacted, `INV-0059` quiet result inconclusive because ClamAV is stale, `INV-0060` inspect mismatch detected. Each VM run restored `clean`.
- Backend pytest: 124 passed.

## Phase 6 verified

- Branch `cursor/phase-1-baseline-d4cb`. Changes are local and uncommitted. No push and no pull request.
- Approved fixtures added, with the original placeholder fixtures kept:
  - `quiet-negative.py` SHA-256 `bd71d1e2feced77465f8936c57539d1cca1592d6bac9ac2ab3800a4b462355a0`
  - `gitleaks-canary.py` SHA-256 `d2cd90d141018ad644a89a0fdab9bc7d5c6340e6e45caed65868078d4046603c`
  - `inspect-mismatch.txt` SHA-256 `c3688b18c83b156b0e28e011c32500b3dabcbd990961ab0b0d8a2f84e05cd2e7`
  - `demo-fixture.py` SHA-256 `0db7ae564bb55da91ba85c3587793d3d36b581e119f0383b14d5c697578d7b8b`
- The Gitleaks canary is a synthetic non-functional credential. It was scanned only inside the offline analysis VM and was not sent to any service. Findings redacted the value.
- Bandit 1.9.4 was installed in the guest from verified local wheels with no network adapter. The clean snapshot was retaken. Current snapshot `clean` UUID is `d0d0d54f-b245-4ff5-ba70-0a18c1fcfe23`. After restore, guest Bandit reported `1.9.4`.
- Live investigations:
  - `INV-0045` `gitleaks-canary.py`: Gitleaks `aws-access-token`, coverage reduced because the ClamAV database is stale, verdict suspicious, restore healthy.
  - `INV-0046` `quiet-negative.py`: no findings, coverage reduced because the ClamAV database is stale, verdict inconclusive.
  - `INV-0048` `demo-fixture.py`: YARA canary, Bandit `B105`, dynamic `DYN-QUIET`, host execution false.
  - `INV-0049` `inspect-mismatch.txt`: `extension_mismatch`, Bandit skipped, coverage reduced.
- `INV-0047` failed on a Gitleaks guest-file sharing violation. The copy path now retries and keeps the snapshotted guest binary when it still answers a version check. `INV-0049` then completed.
- Host Gitleaks remains absent. `/api/scanners` reports host health and guest health separately.
- YARA rules are recopied on each investigation.
- Coverage now treats skipped optional scans, stale ClamAV databases, timeouts, failures, and failed version checks as reduced or incomplete. A started process is not a successful version check.
- Signature maintenance still refuses NIC attach and download. At Phase 6, `data/sandbox/updates` had no verified local media. Later verified CVD media was copied; see **Current workstation state**.
- At Phase 6, Semgrep and Trivy were missing. They were installed later. Labelled-fixture scanning remains host-only.
- At Phase 6, historical leftovers `INV-0009`, `INV-0011`, `INV-0012`, and `INV-0013` remained. Those leftovers and the matching evidence folders were deleted later. Defender real-time protection remained enabled. The analysis VM ended powered off with `nic1` none.
- Backend pytest: 115 passed. Frontend vitest: 2 passed. Frontend `tsc` and production build passed.

## Still unverified or limited

- Semgrep positive detection on an approved fixture is not verified. The quiet practice scan completed with no findings.
- Trivy positive detection is not verified. A quiet `quiet-negative.py` run completed with finding count 0.
- ClamAV EICAR detection was verified in the guest against the refreshed daily 28218 database. That is a signature test, not a malware verdict and not production readiness.
- Host optional scanners remain unavailable on Windows.
- The product on this development PC is still in progress, limited, synthetic-only, and not production-ready.

## Phase 5 results that still stand

- Dynamic behaviour checks run only inside `AegisSecurity`. The Windows host does not execute samples.
- Gitleaks 8.30.1 and official default rules remain guest-only.
- `INV-0044` remains the earlier live `demo-fixture.py` record from Phase 5.

## Startup

```powershell
docker compose up -d postgres
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd ..\frontend
npm run dev
```

Sign in with the administrator username and password in `.env`. This development PC accepts only approved harmless fixtures and the localhost fixture URL. After a restart, new investigations stay blocked until startup recovery verifies cleanup and isolation. `/api/health` reports whether analysis is ready, limited, or blocked.

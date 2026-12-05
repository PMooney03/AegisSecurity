# Implementation status

Updated 5 December 2026 from commands run on this workstation.

## Completed and tested

- Repository layout, FastAPI application, PostgreSQL 16 via Docker Compose, Argon2id sessions, CSRF, and roles.
- Streamed SHA-256 file integrity: baselines, HMAC manifests, add, modify, delete, possible rename, extension change, and unreadable-not-deleted classification.
- Evidence storage outside the web root, deletion request and admin confirm, and hash verification after analysis.
- Built-in secrets, static-indicator, file-inspection, and network-indicator scanners, with redaction before persistence.
- Optional YARA, ClamAV, Bandit, and Gitleaks adapters. Missing binaries are reported as unavailable.
- Deterministic correlation, explainable 0–100 risk, ATT&CK subset mapping, CycloneDX-style SBOM parsing, and a synthetic local advisory snapshot.
- TXT, JSON, HTML, and PDF reports. TXT authentication was verified.
- HMAC audit chain and checkpoint verification.
- Synthetic demonstration path, labelled and excluded from Command Centre totals unless the filter is enabled.
- Sandbox preflight parser and live `VBoxManage` check. Upload is blocked when preflight fails.
- React Command Centre and the workspace pages, bound to the API.
- Ollama client. `llama3.2` answered a live request for `INV-0001`. The response is labelled AI interpretation, claims that do not cite a real finding ID are dropped, and the six stored findings stayed at their scanner severities (`overrides_findings` false). If Ollama is down the endpoint returns 503 and does not invent an explanation.

## Measured results

Backend pytest: 22 passed.

Frontend vitest: 2 passed.

1,000-file seeded fixture set `synthetic-2026-1000`, external scanners not included, duration 4.269 seconds, 234.24 files/second:

| Task | TP | FP | TN | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Secrets | 150 | 0 | 850 | 0 | 1.0 | 1.0 | 1.0 |
| Static indicators | 100 | 0 | 900 | 0 | 1.0 | 1.0 | 1.0 |
| Extension mismatch | 50 | 0 | 950 | 0 | 1.0 | 1.0 | 1.0 |

Credential leakage in scanner evidence: 0 files. Integrity fixture: added, modified, and deleted files detected. A mutated baseline manifest failed verification, and the intact manifest passed. These figures describe this fixture set and these rules. They are not a field measurement of malware detection.

Live API check against PostgreSQL: administrator sign-in, synthetic investigations complete with the raw fixture token absent from the TXT report, and an audit chain that verifies. `INV-0012` was a real upload of the inert `demo-fixture.py` sample. It completed inside the offline VM, the evidence hash verified, and the clean snapshot was restored. The score was 100 / critical on that seeded sample. YARA inside the guest matched the canary. One YARA output line was also stored as a second finding whose rule id looks like `0x117:$canary:`.

## Not tested or not complete

- The guest account must be unlocked after provisioning (`passwd -S` shows `P`). A locked account makes the result copy fail before any findings return. `scripts/prepare-sandbox.ps1` unlocks it on a new build.
- Bandit, Gitleaks, Semgrep, and Trivy are not installed. YARA and ClamAV are installed in the analysis VM and are absent from the Windows PATH, so the host scanner list shows them as unavailable.
- Repeating an upload of a file that already completed returns the existing investigation. Failed uploads can be submitted again.
- If the local model returns prose that is not JSON, `/api/ai/ask` returns 502 and leaves the investigation unchanged. Object-shaped remediation from the model is flattened to text. That commentary is not a scanner result.
- Playwright browser automation of the signed-in UI was not completed. The login screen was rendered at http://127.0.0.1:5173. Signed-in behaviour was verified through the API.
- Full ATT&CK corpus, a current OSV snapshot, and Semgrep/Trivy execution are not bundled. Coverage is reported as reduced where those sources are absent.
- Tamper-evident audit storage is not tamper-proof. An operator who has the HMAC key and the checkpoint file can rewrite history.

## Startup

```powershell
docker compose up -d postgres
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd ..\frontend
npm run dev
```

Sign in with the administrator username and password in `.env`.

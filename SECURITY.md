# Security

## Threat model

Aegis Security assumes a local operator on a trusted workstation. The relevant threats are a malicious or unexpected file submitted for analysis, tampering with baselines or audit history, credential material leaking into a report, and a scanner parser being exercised by hostile input.

The platform is not a boundary against a hostile operator who controls the host, the database, and the HMAC keys. An attacker in that position can forge a checkpoint if they also have the key.

## Controls

- Argon2id password hashes, HTTP-only session cookies, CSRF on mutations, login rate limiting, and roles enforced in the API.
- Localhost binds for the API, PostgreSQL, and the UI dev server.
- Uploads are size-limited. Filenames containing a slash, a null, or `..` are rejected. Evidence bytes are stored under a random directory, not the original name.
- Secrets are redacted before findings, reports, logs, and AI prompts are stored. Correlation fingerprints are HMAC values, not the secret.
- Archives are inspected from the central directory. Entries that escape the archive, and archives over the file-count, size, or ratio limits, are rejected and not extracted.
- Submitted files are not executed on the Windows host. Approved fixtures may run only inside the offline analysis VM. Static indicators are described as indicators.
- Sandbox preflight failure blocks untrusted analysis.
- `/api/health` fails closed for operator status: recovery that has not verified isolation reports blocked, and missing scanners or reduced coverage are reported as limitations rather than a clean result.
- Reports are escaped for HTML and authenticated with HMAC-SHA256.
- The audit chain and checkpoint are verified together.

## Credential handling

No production credential is hard-coded. The admin password and the HMAC keys come from the environment or from files created under `data/keys` on a development machine. Production startup refuses to invent missing keys. Detected credential patterns are not sent to an external service and are not used.

## Isolation limitations

`AegisSecurity` is provisioned and isolated on this workstation. Preflight requires the VM, snapshot `clean`, a recorded snapshot UUID that matches the live snapshot, an unmodified current state, no NIC, no shared folders, and clipboard, drag-and-drop, and USB off. If any mandatory check fails, analysis stays blocked.

This development PC is synthetic-only. The API and worker reject unknown samples and public internet URL fetches. Approved local samples are the labelled fixture, `demo-fixture.py`, `quiet-negative.py`, `gitleaks-canary.py`, `inspect-mismatch.txt`, and the localhost fixture URL `http://127.0.0.1:8765/demo-fixture.py`. The control-plane API does not download URL samples. Virtual disks still store those bytes on this PC while a job runs. Defender stays enabled. The Gitleaks canary is a synthetic non-functional credential. It is not a real credential and it is never sent to any service.

The acquisition VM was not built on this development PC. A guest that cannot reach the host cannot fetch the localhost fixture, and giving that guest host or LAN reach would weaken isolation. URL jobs stage the fixture under `data/sandbox/acquisition` and delete that staging copy after the job. Historical inbox transfer leftovers for `INV-0009`, `INV-0011`, `INV-0012`, and `INV-0013` were deleted. The stored evidence folders for those same investigations were also deleted. Later investigations and reports were left in place.

Dynamic behaviour checks run only inside `AegisSecurity`, still with no network adapter. Only the original approved executable fixture hashes are executed there. The Phase 6 quiet, Gitleaks, and inspect fixtures are approved for scanning and are not executed. The clean snapshot is restored after every run. Gitleaks 8.30.1, Bandit 1.9.4, Semgrep 1.190.0, and Trivy 0.77.0 run in the guest. Host copies of those optional scanners stay absent, so submitted content is scanned only inside that VM. Trivy uses a local vulnerability database copied in while the VM stayed offline. Semgrep uses a local offline rule file and does not fetch a registry. The analysis VM was not given a network adapter.

ClamAV signature databases were refreshed from verified offline CVD media (`main.cvd`, `daily.cvd`, `bytecode.cvd`) copied through the hash-checked `data/sandbox/updates` path. Guest `clamscan` reported daily 28218 dated 21 December 2026 and did not print the older-than-7-days warning. A later guest-only scan of the standard harmless EICAR test string reported `Eicar-Test-Signature FOUND`. The EICAR file was not written on the Windows host. No malware sample was downloaded. Signature maintenance still does not attach a network adapter to the analysis VM. The VM itself does not download databases. Submit scan `INV-0079` recorded Semgrep 1.190.0 as completed and recorded ClamAV daily 28218 as not stale. Analysis Lab guest health is last recorded investigation health, not a live boot check.

This development PC remains synthetic-only, limited, still in progress, and not production-ready. A recorded scanner version, a completed scan, or an EICAR signature hit is not a production deployment claim. Semgrep positive detection on an approved fixture is not verified. Trivy positive detection is not verified.

Guest control is a host-initiated channel. It is not exposed to the guest as a listening management interface, but it is still a privileged host operation. Findings are copied only after preflight and after Guest Additions and the guest service are ready.

## Static analysis is not proof of safety

A YARA or ClamAV match is a signature hit. A string or AST match is a potential indicator. Correlation raises investigation priority. The malware verdict is a separate field from the risk score, analysis coverage, and infrastructure security status. None of these prove that a file is malware in every case, and `no_threats_detected` is not proof that it is safe. Incomplete coverage is inconclusive.

Signature maintenance is a separate job. It does not attach a network adapter to the analysis VM. The VM itself does not download signature databases. Host-side offline media may be prepared with an approved updater such as `cvdupdate`, then copied only after hash checks.

URL reputation uses local checks only. Confidential URLs are not sent to a third party. If reputation cannot complete under that rule, the sample is not downloaded.

## Reporting a vulnerability

Report security issues privately to the project maintainer. Include the version, the affected control, and enough detail to reproduce it without including live credentials.

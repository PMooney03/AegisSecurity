# Architecture

```mermaid
flowchart LR
  ui[React_UI] --> api[FastAPI]
  api --> db[(PostgreSQL)]
  api --> fim[Integrity_engine]
  api --> evidence[Evidence_vault]
  api --> scanners[Static_scanners]
  api --> corr[Correlation_and_risk]
  api --> reports[Signed_reports]
  api --> audit[Audit_chain]
  api --> worker[Worker_contract]
  worker --> local[Local_VirtualBox_worker]
  local --> vm[Offline_Ubuntu_VM]
  worker -.-> remote[Remote_worker_slot]
  api --> ollama[Optional_Ollama]
```

The trusted application stores uploaded evidence outside the web root, under `data/evidence/<random>/original.bin`. URL jobs stage the localhost fixture under `data/sandbox/acquisition/<investigation>/sample.bin` and delete that staging copy after the job. The browser never receives those paths. Reports are generated on the host from validated finding records.

## Trust boundary

The analysis VM is the boundary for untrusted bytes. During analysis it is expected to have no NIC, no shared folders, no clipboard, no drag-and-drop, and no USB. The host attaches a read-only evidence ISO and collects one JSON export through a host-initiated guest-control copy. The export is schema-validated and redacted again before it is stored. The guest does not receive the database URL, the API, or the Docker socket.

If VirtualBox cannot show a VM that satisfies those checks, the investigation stops in `blocked_by_security_control`. The practice scan uses the same offline VM path as Submit. It stores `origin=synthetic` and is omitted from Command Centre totals unless the operator turns the filter on.

## Investigation states

`submitted`, `validating`, `queued`, `preparing_sandbox`, `analysing`, `processing_findings`, `generating_report`, `restoring_sandbox`, `completed`, `failed`, `cancelled`, `blocked_by_security_control`.

A sandbox investigation can reach `completed` after the evidence hash still matches and the report was written. Snapshot restore is recorded separately. If restore fails after a malware verdict exists, the verdict is kept and infrastructure security status is set to critical. The practice scan uses that same restore path.

The dashboard and API talk to a worker contract. The local VirtualBox worker is the first implementation. A remote-worker slot is present and is not configured on this development PC. Results are shown as three fields: malware verdict, analysis coverage, and infrastructure security status. The numeric score remains supporting detail.

On this development PC, URL intake accepts only the localhost fixture. Local reputation runs before the worker fetch. Public internet URLs are rejected. The acquisition VM was not built here, because fetching the localhost fixture from a guest would require host reach. The analysis VM stays without a network adapter.

Sandbox jobs keep static scanning in the guest, then run approved-fixture dynamic checks inside the same offline VM. Behaviour records, reliability notes, and correlations are stored with the investigation. The Windows host does not execute the sample. Snapshot restore remains mandatory. Gitleaks, Semgrep, and Trivy run inside the offline analysis VM when installed there. Trivy uses a local vulnerability database in the guest; the Windows host does not install those optional scanner binaries.

## Original engines

File integrity hashes files in 1 MiB chunks, signs the baseline manifest with HMAC-SHA256, and refuses to follow a link that resolves outside the monitored directory. An unreadable file is recorded as unreadable, not deleted. Baselines are not rewritten when a change is detected. A new baseline requires an explicit create or approval.

Correlation rules are deterministic and name the contributing finding IDs. Risk is a documented weighted score from 0 to 100. Coverage is a separate field. A score of zero is not a safety claim. Incomplete required coverage makes the malware verdict inconclusive. Reduced optional coverage cannot produce `no_threats_detected`.

The audit log is an HMAC chain. A checkpoint file under `data/audit/checkpoint.json` is authenticated with the same class of key. Verification fails closed if the file is missing, the chain breaks, or the count and head disagree with the checkpoint. This detects tampering. It does not make the disk tamper-proof.

## Data

SQLAlchemy models in `backend/app/models/entities.py` are created on startup. Alembic is configured for later revisions. Optional scanners are adapters around YARA, ClamAV, Bandit, Gitleaks, Semgrep, and Trivy and are recorded as unavailable when the binary is absent.

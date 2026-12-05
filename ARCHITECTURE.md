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
  api --> sandbox[Sandbox_manager]
  sandbox --> vm[Offline_Ubuntu_VM]
  api --> ollama[Optional_Ollama]
```

The trusted application stores evidence outside the web root, under `data/evidence/<random>/original.bin`. The browser never receives that path. Reports are generated on the host from validated finding records.

## Trust boundary

The analysis VM is the boundary for untrusted bytes. During analysis it is expected to have no NIC, no shared folders, no clipboard, no drag-and-drop, and no USB. The host attaches a read-only evidence ISO and collects one JSON export through a host-initiated guest-control copy. The export is schema-validated and redacted again before it is stored. The guest does not receive the database URL, the API, or the Docker socket.

If VirtualBox cannot show a VM that satisfies those checks, the investigation stops in `blocked_by_security_control`. A synthetic demonstration is a separate path: it scans a generated inert fixture on the host, stores `origin=synthetic`, and is omitted from Command Centre totals unless the operator turns the filter on. That path does not claim isolation.

## Investigation states

`submitted`, `validating`, `queued`, `preparing_sandbox`, `analysing`, `processing_findings`, `generating_report`, `restoring_sandbox`, `completed`, `failed`, `cancelled`, `blocked_by_security_control`.

A sandbox investigation can reach `completed` only after the evidence hash still matches, the report was written, and snapshot restore succeeded. The synthetic path does not use the VM, so restoration is not applicable and is not reported as passed.

## Original engines

File integrity hashes files in 1 MiB chunks, signs the baseline manifest with HMAC-SHA256, and refuses to follow a link that resolves outside the monitored directory. An unreadable file is recorded as unreadable, not deleted. Baselines are not rewritten when a change is detected. A new baseline requires an explicit create or approval.

Correlation rules are deterministic and name the contributing finding IDs. Risk is a documented weighted score from 0 to 100. Coverage is a separate field. A score of zero is not a safety claim.

The audit log is an HMAC chain. A checkpoint file under `data/audit/checkpoint.json` is authenticated with the same class of key. Verification fails closed if the file is missing, the chain breaks, or the count and head disagree with the checkpoint. This detects tampering. It does not make the disk tamper-proof.

## Data

SQLAlchemy models in `backend/app/models/entities.py` are created on startup. Alembic is configured for later revisions. Optional scanners are adapters around YARA, ClamAV, Bandit, and Gitleaks and are recorded as unavailable when the binary is absent.

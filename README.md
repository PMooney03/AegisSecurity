# Aegis Security

Aegis Security is a local practice platform for analysing approved harmless files in an isolated offline VM, so the Windows host does not execute them. **Run the practice scan** and **Submit** both store the accepted file as evidence on this PC and send it into `AegisSecurity`. That guest stays isolated: no network adapter, no shared folders, clipboard off, drag-and-drop off, and USB off. Built-in scanners look for credentials, suspicious strings, file anomalies, and known indicators. YARA, ClamAV, Bandit, Gitleaks, Semgrep, and Trivy are installed and working in the analysis VM. Those same tools are not installed on this Windows PC, and scans use the VM. Static scanners for those VM jobs run inside the guest. Approved executable fixtures may also run approved-fixture dynamic checks there. After a VM job, the clean snapshot is restored and the VM is left powered off.

Each investigation records findings, a supporting risk score, analysis coverage, and a separate malware-verdict field. Reports and the HMAC audit chain stay on this PC. Detected secrets are redacted. A low score is not a clean bill of health, and a finished scan is not proof that a file is safe. Unknown files and public internet URLs are rejected. The platform fails closed: if isolation preflight or recovery checks fail, analysis stays blocked.

This has only been tried with harmless practice files so far, not real malware. A later guest-only check used the standard harmless EICAR test string, which is a signature test and not real malware. This development PC is **synthetic-only** and accepts the labelled practice fixture `synthetic-credential-indicator.py`, `demo-fixture.py`, `quiet-negative.py`, `gitleaks-canary.py`, `inspect-mismatch.txt`, and the localhost fixture URL. The header shows **LIMITED** when scanners, signatures, or coverage are incomplete. Quiet analysis with reduced coverage stays inconclusive. This development PC is **limited**, **still in progress**, and **not production-ready**.

## Run it

You need Python 3.12 or newer, Node.js, and Docker. On Windows use `py -3`. The `python` command from the Microsoft Store will not work. VirtualBox is needed for **Run the practice scan** and **Submit**. Vagrant is needed when `scripts\prepare-sandbox.ps1` creates or rebuilds the analysis VM. Ollama is only needed for **AI Analyst**.

You can start the stack with the helper script:

```powershell
.\scripts\dev.ps1
```

Or start the pieces yourself.

```powershell
copy .env.example .env
```

Open `.env` and set `SENTINEL_ADMIN_PASSWORD` to at least 12 characters. You may also set `SENTINEL_ADMIN_USERNAME`; if that key is empty the first administrator username is `admin`. There is no default password. Do not paste the password into chat, a ticket, or this README.

```powershell
docker compose up -d postgres
cd backend
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The API also starts the in-process worker and a localhost fixture server on `127.0.0.1:8765`.

In a second terminal:

```powershell
cd frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5174
```

On this PC the signed-in app is at **http://127.0.0.1:5174**. Sign in there with the username and `SENTINEL_ADMIN_PASSWORD` from the local `.env` file. The API stays on http://127.0.0.1:8000. Postgres listens on `127.0.0.1:5432`.

`.\scripts\dev.ps1` may print port 5173 if you do not pass `--port 5174`. Use the address that Vite prints, or start the UI on 5174 as above so it matches this README.

`.env`, `data/sandbox/guest.pass`, `data/keys/`, and the other local credential files are gitignored. Do not commit them.

## Architecture on this PC

| Piece | Where it runs |
| --- | --- |
| Website (React) | This PC, http://127.0.0.1:5174 |
| API, in-process worker, fixture server | This PC, http://127.0.0.1:8000 and `127.0.0.1:8765` |
| PostgreSQL | This PC, `127.0.0.1:5432` |
| Evidence vault, reports, audit chain | This PC under `data/` |
| Analysis VM `AegisSecurity` | Local VirtualBox guest, offline: no NIC, no shared folders, clipboard off, drag-and-drop off, USB off |
| Built-in scanners (secrets, static, inspect, network) | Guest path for the practice scan, **Submit**, and the localhost fixture. The Validation page still measures a generated synthetic dataset on this PC |
| YARA, ClamAV, Bandit, Gitleaks, Semgrep, Trivy | Installed and working in the analysis VM. Not installed on this Windows PC. Scans use the VM |
| Phase 10 remote analysis worker | Not built on this PC |
| Acquisition VM | Not built on this PC |

Findings, reports, audit events, and the database stay on this PC. Detected credentials are redacted and are not sent to an external service. Virtual disks can still hold sample bytes on this PC while a job runs. Defender stays enabled.

More detail: [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## Buttons on Analysis Lab

All of these are on **Analysis Lab**.

| Control | What you use it for |
| --- | --- |
| **Run the practice scan** | Offline VM scan of the labelled practice fixture `synthetic-credential-indicator.py`. The Windows host does not execute that file. |
| **Submit** (under **Scan an approved file**) | Offline VM scan. Approved files on this PC: `demo-fixture.py`, `quiet-negative.py`, `gitleaks-canary.py`, and `inspect-mismatch.txt`. Unknown files are rejected. |
| **Fetch localhost fixture** (under **Check the localhost fixture address**) | Only `http://127.0.0.1:8765/demo-fixture.py` is accepted. Public internet URLs are rejected. |

Press **Run the practice scan** or **Submit** once. A line appears with a code like `INV-0073`. Click the code. That page is the result. Refresh until it says completed or failed.

If you run the same approved file again after it already finished, you get the same investigation back. For **Submit**, tick **Request fresh analysis** when you need a new scan after a scanner or signature update.

## Once you are signed in

1. Prepare the VM if needed, then open **Sandbox** and check that preflight rows say `pass`. Command Centre maps those same passing rows to **Passed**.
2. **Analysis Lab → Start here → Run the practice scan.** Open the investigation code and refresh until it says completed or failed. This sends the labelled practice fixture into the offline analysis VM. The Windows host does not execute it.
3. **Analysis Lab → Scan an approved file → Choose File → Submit** once. Use an approved fixture from this repo. Open the new code and refresh until it says completed or failed.
4. **File Integrity**, **AI Analyst**, **Reports**, and **Audit Trail** as needed.

### Command Centre

Home screen. Operator status states that work is still in progress and limited on this development PC. Counts, the activity chart, recent events, latest result, and sandbox controls sit on this page. Leave **Include synthetic demonstrations** unticked unless you want practice runs mixed into the totals. The latest-result link includes practice runs so you can open the newest completed investigation.

Command Centre is the home screen after sign-in. It shows operator status, counts, recent activity, the latest result, and whether the analysis VM isolation checks passed.

![Command Centre](Images/readme-command-centre.png)

### Analysis Lab

This is the sample-file page. File Integrity and Supply Chain take directory paths instead.

**Start here** is the main block: **Run the practice scan**. It sends the labelled practice fixture into the offline analysis VM. The Windows host does not execute that file.

**Scan an approved file** holds **Submit**. **Check the localhost fixture address** holds the localhost URL fetch. **Scanner availability** lists the analysis VM tools and the Windows tools that are not installed on this PC.

Analysis Lab is where you start a scan. Use **Run the practice scan** or **Submit** with an approved fixture. **Scanner availability** shows YARA, ClamAV, Bandit, Gitleaks, Semgrep, and Trivy as working in the analysis VM, with a version and the note that a version is not proof of a detection. The same tools are listed as not installed on this PC, and scans use the analysis VM.

![Analysis Lab](Images/readme-analysis-lab.png)

### The result

Click the `INV-` code, or open **Investigations** and click the row.

The first card states the malware verdict in plain words and shows the supporting score. Findings are listed in the next card, **What was found**. The labelled malware-verdict field sits under **More detail**. A score is not proof. Reduced coverage is not a clean safe result. A finished scan does not mean the file is safe.

Scanner detail and the file hash stay under **More detail**. Named secret patterns in a finding are stored as labels such as `[REDACTED:aws_access_key]`. Some other redaction paths use `[REDACTED]`.

The investigation page is the finished result. It shows the plain-language verdict, score, coverage, and findings for one scanned file.

![Finished investigation](Images/readme-investigation-result.png)

### Sandbox

Open this before the first practice scan or **Submit**.

Preflight rows on this page should say `pass`: VM `AegisSecurity` present, snapshot `clean`, powered off between jobs, no NIC, no shared folders, clipboard / drag-and-drop / USB off. Crash recovery and offline signature status also appear on this page.

**Powered Off** in VirtualBox is correct when you are not scanning. Aegis Security starts the VM for the practice scan and for **Submit**, then shuts it down when results are back.

```powershell
.\scripts\prepare-sandbox.ps1
```

Run that from the project folder when the VM needs creating or rebuilding. Setup may need a network. The scan does not.

Sandbox is the isolation check page. Confirm the VM is present, powered off between jobs, and still offline before you scan.

![Sandbox](Images/readme-sandbox.png)

### Validation

Validation runs or shows the seeded 1,000-file synthetic measurement on this PC. Those numbers are a lab measurement, not a production claim.

![Validation](Images/readme-validation.png)

### Other pages

**File Integrity**, **Reports**, **Audit Trail**, **Investigations**, and **AI Analyst** stay in the sidebar: folder baselines, report downloads, the HMAC audit chain, the investigation list, and optional local Ollama explanation. Evidence Vault, Intelligence, Incidents, Supply Chain, and Settings are also there for operator work that is still limited on this PC.

## Scanners

Four tools ship with the API: secrets, suspicious strings, file inspection, and network indicators. The network tool records addresses it sees in the file. It does not connect to them.

Optional tools on the analysis VM guest path:

| Tool | Status on this PC |
| --- | --- |
| YARA | Installed and working in the analysis VM. Not installed on this Windows PC. Scans use the VM |
| ClamAV | Installed and working in the analysis VM. Not installed on this Windows PC. Scans use the VM. Signature databases were refreshed from verified offline CVD media (`main.cvd`, `daily.cvd`, `bytecode.cvd`). Submit scan `INV-0079` recorded daily 28218 dated 21 December 2026 and did not mark the database stale. A later guest-only check of the standard harmless EICAR test string reported `Eicar-Test-Signature FOUND`. That is a signature hit on a test string, not a production-readiness claim |
| Bandit | Installed and working in the analysis VM. Not installed on this Windows PC. Scans use the VM |
| Gitleaks | Installed and working in the analysis VM. Not installed on this Windows PC. Scans use the VM |
| Semgrep | Semgrep 1.190.0 and local offline rules are installed and working in the analysis VM. Not installed on this Windows PC. Scans use the VM. Submit scan `INV-0079` recorded Semgrep as completed on a normal VM scan. Positive detection is not verified |
| Trivy | Installed and working in the analysis VM (0.77.0) with a local vulnerability database under the guest cache. Not installed on this Windows PC. Scans use the VM. Quiet results on negative fixtures are not positive detection verification |

YARA, ClamAV, Bandit, Gitleaks, Semgrep, and Trivy are installed and working in the analysis VM. Those same tools are not installed on this Windows PC, and scans use the VM. Analysis Lab guest rows read like `Working in the analysis VM. Version 1.190.0. A version is not proof of a detection.` Host scanner rows read `Not installed on this PC. Scans use the analysis VM.` Coverage stays reduced when a guest scanner is missing, fails, or times out. After Submit scan `INV-0079` of the approved `gitleaks-canary.py` fixture, Semgrep health is completed for version 1.190.0, ClamAV health is daily 28218 and not stale, and that investigation recorded coverage as complete. A version is not proof of a detection. This development PC remains synthetic-only, limited to harmless practice files, not tested with real malware, and not production-ready.

## For a fork: offline scanners and databases

YARA, ClamAV, Bandit, Gitleaks, Semgrep, and Trivy are installed and working in the analysis VM. Those same tools are not installed on this Windows PC, and scans use the VM. They are not a normal Windows install. A fork does not include `data/`, the kits, the databases, or `data/sandbox/guest.pass`. Leave Defender enabled. Do not add a network adapter to the analysis VM for scans or signature updates. Do not commit databases, kits, or passwords.

1. From the project folder, run:

```powershell
.\scripts\prepare-sandbox.ps1
```

That script creates the analysis VM, writes the local `data/sandbox/guest.pass` file if it is missing, then isolates the VM: no NIC, clipboard off, drag-and-drop off, USB off, snapshot `clean`. Setup may need a network. Scans do not. Open **Sandbox** and confirm the preflight rows say `pass`. Leave the VM powered off between jobs.

2. YARA rules ship in the repo at `sandbox/rules/sentinel.yar`. Each VM job recopies them. VM provision installs YARA and ClamAV in the guest.

3. Prepare ClamAV signature media on a networked PC. `SECURITY.md` names `cvdupdate` as an approved updater for host-side offline media. Put `main.cvd`, `daily.cvd`, `bytecode.cvd`, and a matching `SHA256SUMS` in `data/sandbox/updates`. Unverified media is not copied. In the signed-in app, open **Sandbox** and press **Check offline signature status**. That job copies verified media into the isolated VM, retakes snapshot `clean`, and does not download databases or attach a network adapter.

4. Optional guest tools need local kits a fork does not receive. Keep verified kits under `data/sandbox/tools/`: `gitleaks-linux`, `bandit-linux`, `semgrep-linux`, `trivy-linux`, `trivy-db`, and `clamav-db`. Obtain official packages and databases on a networked PC, verify hashes, then copy them into the guest while the VM stays offline. If `data/sandbox/tools/gitleaks-linux/gitleaks` is present, run:

```powershell
.\scripts\install-gitleaks-guest.ps1
```

That script refuses to continue if the analysis VM has a network adapter. This repo has no installer script for Bandit, Semgrep, or Trivy. Bandit on this PC was installed in the guest from verified local wheels with no network adapter. Semgrep uses a local offline rule file and does not fetch a registry. Trivy uses a local vulnerability database copied in while the VM stayed offline.

A fork stays synthetic-only, limited to harmless practice files, not tested with real malware, and not production-ready.

## Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest
cd ..\frontend
npm test
```

## Layout

| Path | What it is |
| --- | --- |
| `backend/` | The API, worker, and scanners |
| `frontend/` | The website |
| `sandbox/` | Guest analysis agent and rules |
| `scripts/` | Start the app, and prepare the VM |
| `security/rules/` | The small ATT&CK list and the YARA canary |
| `Images/` | Screenshots used by this README |
| labelled practice fixture | Built-in `synthetic-credential-indicator.py` bytes used by **Run the practice scan** |
| `demo-fixture.py` | Approved sample for **Submit** |
| `quiet-negative.py` | Approved quiet negative fixture |
| `gitleaks-canary.py` | Approved Gitleaks canary. Synthetic non-functional credential |
| `inspect-mismatch.txt` | Approved inspect-positive fixture |

## What stays off GitHub

`.env`, `data/sandbox/guest.pass`, `data/keys/`, other local password and key files, `data/` (saved files), local databases (`*.db`, `*.sqlite`, `*.sqlite3`), `backend/.venv/`, `frontend/node_modules/`, `evaluation/datasets/`, and the local `two-vm-architecture.md` note are gitignored. Do not commit those credential files. Pierce pushes this repository himself when he chooses. Phase 10 remote analysis stays off this PC.

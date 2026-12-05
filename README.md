# SENTINEL

Local security operations console. Detect. Analyse. Understand. Defend.

SENTINEL watches files you choose, stores evidence outside the web root, and explains what static scanners found. A submitted file is read. It is not executed. A quiet scan is not proof that a file is safe, and a high score is not proof that a file is malware.

There are two ways to look at a file:

| Action | What it does |
| --- | --- |
| **Run labelled fixture** | Scans a built-in sample on this PC. The report says the sandbox was not used. These runs stay out of Command Centre totals unless you tick **Include synthetic demonstrations**. |
| **Submit** | Sends your file into the offline analysis VM, copies the findings back, and restores the clean snapshot. This is the real investigation. |

Press **Submit** once. Every older failed row in **Investigations** can be ignored. Open the new `INV-` link that appears under the Submit button and wait. The VM powers itself on and then off. Leave it powered off in VirtualBox while nothing is running.

## Console

Sign in at http://127.0.0.1:5173. The left nav is the product. **ONLINE** in the corner means the API answered. It does not mean the analysis VM is running. The VM is supposed to be powered off until you press **Submit**.

### Command Centre

Use this when you want the current picture: how many files were actually analysed, how many findings are still open, and what just happened. The numbers are rows in the database. They are not sample data baked into the page.

Open **Command Centre** after you sign in. Read the four counts, then the chart, then **Recent security events**. Each event names the investigation it came from. Click that investigation when you want the full finding. Leave **Include synthetic demonstrations** off if you only want live uploads in the totals. Tick it when you want the labelled fixture runs counted too.

![Command Centre with live totals from completed investigations](<Images/Screenshot 2026-12-05 005423.png>)

### Analysis Lab

Use this when you have a file and you want it scanned. This is the only page that accepts a file. Nothing here runs the file.

There are two buttons because they do different jobs:

1. **Choose File**, then **Submit**. The file is hashed, packed onto a disc, and analysed inside the offline VM. Use this for a file you do not trust. Press it once. If that exact file already completed, the page returns the existing investigation instead of starting another one. If the last attempt failed, you can submit it again.
2. **Run labelled fixture**. This scans a built-in sample on the API host so you can see a finished report without a VM. The report says the sandbox was not used. Use it to learn the screens. Do not use it as the result for a file you care about.

Under the form, **Scanner availability** tells you what will actually run. The four `sentinel-*` rows ship with the API. **Binary is not on PATH** means that optional program is missing on this PC, so it is skipped. A skip is recorded as reduced coverage. It is not turned into a finding.

![Analysis Lab showing Submit and the labelled fixture as separate actions](<Images/Screenshot 2026-12-05 005412.png>)

### Investigation

Use this when the scan has finished and you need the reason for the score. The list of every job, including the old failed ones, is **Investigations**. Each row is a link. The status line under **Submit** is also a link to the job you just started.

On the page, read the three cards first. **Risk** is the score and the band. **Evidence** is the stored copy and its SHA-256. **Integrity** says whether that hash still matches and, for a live upload, whether the VM was put back on the clean snapshot. Under that, **Why this score** is the arithmetic: which indicator counted, which correlation rules fired, and the band that sum landed in. The score does not prove the file is safe or malicious.

Then read **Findings** one at a time. Each one names the rule, the line, the confidence, and a short remediation. A credential match is stored as `[REDACTED:…]`. The raw secret is not kept. **Create incident** records that finding for follow-up. It does not contact the address or run the string that was found. Further down are the correlation notes, the ATT&CK names (low confidence, local subset only), and the report downloads.

Refresh the page while the state is still running. Stop when it says completed or failed. On a failure, the red line is the reason. Older failed rows from earlier setup attempts can be ignored.

![Completed sandbox investigation for demo-fixture.py](<Images/Screenshot 2026-12-05 005352.png>)

### Sandbox

Use this before the first **Submit**, and again any time an upload comes back blocked. Untrusted files are only accepted when these checks pass. Docker is not this boundary.

Run `.\scripts\prepare-sandbox.ps1` once from the repo root. Then open **Sandbox**. Every mandatory row should say passed: the VM `sentinel-analysis` exists, the snapshot is named `clean`, that snapshot identity was recorded, no network adapter is attached, no shared folder is mounted, and clipboard, drag-and-drop, and USB are off. The VM stays powered off in VirtualBox between jobs. That is the isolated state, not a crash. Do not press Start. The API powers the VM on for the analysis and powers it off again when the findings are copied back.

If a row fails, **Submit** stays in `blocked_by_security_control` and no findings are invented. Fix the VM with the prepare script, then look at this page again.

![Sandbox controls passed while the VM is isolated](<Images/Screenshot 2026-12-05 005453.png>)

### File Integrity

Use this when you care about a folder on this PC changing, not about a suspicious file in a VM. Typical targets are a script directory, a config directory, or a drop folder you own. The scan hashes files. It does not execute them.

Open **File Integrity**. Register the directory. Take a baseline. That baseline is HMAC-signed and is not rewritten just because a later scan saw a change. Edit or add a file, then scan again. Added, modified, deleted, and renamed files are listed. A file that cannot be read is reported as unreadable, not as deleted. Open a modified row to see the diff.

![File integrity scan with an added file and a modified file](<Images/Screenshot 2026-12-05 005443.png>)

### Reports

Use this when you need a copy you can keep or hand to someone else. Each finished investigation gets four files: TXT for reading, JSON for another tool, HTML for a browser, and PDF for a fixed copy. Each report is authenticated with HMAC-SHA256. Real uploads and synthetic fixtures are labelled, so a fixture report is not presented as a sandbox result.

Open **Reports** for the full list, or use the txt / json / html / pdf links at the bottom of an investigation. Download the format you need. A synthetic row will say the sandbox was not used. A live row is the one to keep for a file you submitted.

![Report list for real and synthetic investigations](<Images/Screenshot 2026-12-05 005610.png>)

### Audit Trail

Use this when you need to know what the console did, and whether that history was edited afterwards. Sign-in, uploads, sandbox preflight, completed investigations, and baseline changes are appended here.

Open **Audit Trail**. The line that matters is **Chain and checkpoint match.** That means the stored events still agree with the checkpoint. If that line fails, treat the trail as suspect. The chain shows tampering. It does not stop someone who holds both the HMAC key and the checkpoint file from rewriting it.

![Audit trail with a matching chain and checkpoint](<Images/Screenshot 2026-12-05 005620.png>)

### Validation

Use this when you want a measured check of the rules before you trust a score on your own files. It generates a seeded set, scans it, and scores the result. It does not scan your documents, and a perfect score on that set is not a malware-detection claim.

Open **Validation** and run the measurement (or the command in [Tests](#tests)). Read precision, recall, and F1 for the secret, static, and inspection checks, then the integrity rows: added, modified, deleted, baseline tamper, baseline intact, and credential leakage. Those numbers describe that generator and these rules. Say that when you quote them.

![Validation results for the seeded 1,000-file set](<Images/Screenshot 2026-12-05 005709.png>)

### AI Analyst

Use this when a completed investigation has findings and you want a plain-language pass over them. The model runs locally through Ollama. It does not scan the file, and it cannot raise or lower scanner severity.

Open **AI Analyst**. The status line should say Ollama is reachable and name the model (this machine uses `llama3.2`). Choose a completed investigation in the dropdown. Leave the failed and empty ones alone: they have no findings, so the reply is "No findings provided." Ask something specific, for example which finding is highest severity and what to do about it. Read the answer as commentary. The scanner findings on the investigation page stay the record.

![AI Analyst asking about an existing investigation](<Images/Screenshot 2026-12-05 005549.png>)

## What you can do

- Sign in with a local administrator created from `.env`. Sessions are HTTP-only cookies. Mutations require CSRF. Roles are administrator, analyst, and viewer.
- Watch a directory for added, modified, deleted, renamed, and unreadable files. An unreadable file is not recorded as deleted. Baselines are HMAC-signed and are not rewritten just because a change was seen.
- Read findings, correlation, a small ATT&CK mapping, and TXT, JSON, HTML, and PDF reports. Reports are authenticated with HMAC-SHA256. Secrets are redacted before they are stored.
- Ask a local Ollama model about an investigation that already has findings. The reply is labelled AI interpretation and cannot change scanner severity. A failed investigation has no findings, so the model has nothing to explain.
- See an audit chain. It shows tampering. Someone who holds the HMAC key and the checkpoint file can still rewrite it.

## Run it

You need Python 3.12 or newer, Node.js, and Docker. On this Windows machine use `py -3`, not the Microsoft Store `python` alias. VirtualBox and Vagrant are required only for **Submit**. Ollama is optional.

```powershell
copy .env.example .env
```

Set `SENTINEL_ADMIN_PASSWORD` in `.env` to at least 12 characters. There is no default password.

```powershell
docker compose up -d postgres
cd backend
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173 and sign in with the username and password from `.env`. The API is http://127.0.0.1:8000. PostgreSQL listens on `127.0.0.1:5432`. If Postgres is down in development, the API falls back to a labelled SQLite file and the Command Centre says so.

`scripts/dev.ps1` starts Postgres, the API, and the UI after `.env` exists.

## First session

Do these in order the first time. The matching page in [Console](#console) explains why that step exists.

1. **Analysis Lab → Run labelled fixture.** Open the finished investigation. You should see redacted credential text, command strings, a score, and report links. That run did not use the VM.
2. **Sandbox.** After `.\scripts\prepare-sandbox.ps1`, every mandatory control should read as passed while the VM is powered off.
3. **Analysis Lab → Choose File → Submit** once, using `demo-fixture.py` or a file of your own. Open the new investigation and refresh until it says completed or failed.
4. **File Integrity.** Register a folder you own, take a baseline, change a file, and scan again.
5. **AI Analyst.** Ask about the completed investigation, not a failed one.
6. **Reports** and **Audit Trail.** Download the live report, then confirm the chain still matches.

## Sandbox

Docker is not the boundary for untrusted files. The VM is `sandbox/Vagrantfile`. Provisioning needs a network. Analysis does not.

```powershell
.\scripts\prepare-sandbox.ps1
```

That command creates `sentinel-analysis` only when it is missing, installs the guest agent, writes `data/sandbox/guest.pass`, removes every NIC, unlocks the guest account, and takes a snapshot named `clean`. Do not run `vagrant up` after that unless you mean to rebuild and run `prepare-sandbox.ps1` again. Do not press Start in VirtualBox.

The host packs the file onto a disc, boots the existing VM, and copies `/opt/sentinel/outbox/findings.json` back. If preflight fails, the upload stays in `blocked_by_security_control` and no findings are invented.

One completed live upload on the development machine is `INV-0012` (`demo-fixture.py`): evidence hash verified, snapshot restored, score 100 / critical on that seeded sample. Details and limits are in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## Scanners

These four ship with the API: secrets, static strings, file inspection, and network indicators. Nothing in the network scanner is contacted.

YARA, ClamAV, Bandit, Gitleaks, Semgrep, and Trivy are optional. **Binary is not on PATH** means that program is missing on the machine running the API, so the host skips it and coverage stays **reduced**. YARA and ClamAV can still be installed inside the VM. A skipped scanner is not a finding.

## Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest
cd ..\frontend
npm test
```

The 1,000-file measurement generates its own fixtures, then scores them:

```powershell
cd backend
.\.venv\Scripts\python.exe -c "from pathlib import Path; from app.evaluation.lab import generate_dataset, evaluate; root=Path('../evaluation/datasets/default'); generate_dataset(root, 1000); print(evaluate(root, b'evaluation-key'))"
```

Those numbers describe that generator and these rules. They are not a malware-detection claim. Generated datasets and result files are gitignored.

## Layout

| Path | Role |
| --- | --- |
| `backend/` | API and the analysis engines |
| `frontend/` | Operations console |
| `sandbox/` | Offline analysis VM |
| `scripts/` | Dev startup and sandbox preparation |
| `security/rules/` | ATT&CK subset, synthetic advisory snapshot, YARA canary |
| `demo-fixture.py` | Inert sample for **Submit**. It is text. It is not run. |

More detail: [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## What stays off GitHub

`.env`, `data/` (evidence, `guest.pass`, HMAC keys), `backend/.venv/`, `frontend/node_modules/`, and `evaluation/datasets/` are gitignored. Check `git status` before the first commit and do not add them.

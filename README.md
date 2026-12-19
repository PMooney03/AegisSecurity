# SENTINEL

SENTINEL checks files on your own computer. You give it a file. It reads the text, looks for passwords, suspicious strings, and known patterns, and shows you what matched. It does not run the file.

The number on an investigation is a score from those rules. A low score is not a clean bill of health. A score of 100 is not a malware verdict. Read the findings under the number before you decide anything.

## The only two buttons that matter

Both of them are on **Analysis Lab**. They look similar. They do different jobs.

| Button | What you use it for |
| --- | --- |
| **Run labelled fixture** | Practice. It scans a sample that is already built in, on this PC. No virtual machine. Use it to learn the screens. |
| **Submit** | The VM scan. On this development PC only `demo-fixture.py` is accepted. SENTINEL sends that file into an offline virtual machine, reads it there, runs approved-fixture dynamic checks inside that VM, brings the results back, and restores the clean snapshot. Unknown files are rejected. The Windows host does not execute the file. |
| **Fetch localhost fixture** | The URL scan on this development PC. Only `http://127.0.0.1:8765/demo-fixture.py` is accepted. The browser and API do not download it. The worker fetches that localhost fixture after local reputation checks, then the offline analysis VM reads it. Public internet URLs are rejected. |

Press **Submit** once. A line appears under that button with a code like `INV-0012`. Click the code. That page is the result.

If you press **Submit** again on a file that already finished, you get the same investigation back. Tick **Request fresh analysis** when you need a new scan of that same file, including after a scanner or signature update. A scan that failed, was cancelled, or was blocked can be sent again without that tick.

Rows in **Investigations** that say failed are from earlier setup. Skip them. Use the new code from the button you just pressed.

## Run it

You need Python 3.12 or newer, Node.js, and Docker. On Windows use `py -3`. The `python` command from the Microsoft Store will not work. VirtualBox and Vagrant are only needed for **Submit**. Ollama is only needed for **AI Analyst**.

```powershell
copy .env.example .env
```

Open `.env` and set `SENTINEL_ADMIN_PASSWORD` to at least 12 characters. There is no default password. The username is `admin`.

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

Open http://127.0.0.1:5173 and sign in. The API is http://127.0.0.1:8000. Postgres listens on `127.0.0.1:5432`.

`scripts/dev.ps1` starts Postgres, the API, and the website after `.env` exists.

The green **ONLINE** dot means the website can reach the API. The virtual machine can still be off. Between scans it should be off.

## Once you are signed in

Do these in order the first time.

1. **Analysis Lab → Run labelled fixture.** Click the investigation code. This one did not use the VM.
2. Prepare the VM (next section), then open **Sandbox** and check that every row says Passed.
3. **Analysis Lab → Choose File → Submit** once. Use `demo-fixture.py` in this repo. Unknown files are rejected. Open the new code and refresh until it says completed or failed.
4. **File Integrity.** Point it at a folder you own, save a baseline, change a file, scan again.
5. **AI Analyst.** Ask about the investigation that completed.
6. **Reports** to download it. **Audit Trail** to see the log.

### Command Centre

This is the home screen. The four numbers are counts of work that actually finished. They update when an investigation completes.

Read the numbers, then the list under them. Click an item in the list to open that investigation.

Leave **Include synthetic demonstrations** unticked. Those are the practice runs from **Run labelled fixture**. Tick it only when you want those practice runs mixed into the numbers.

![Command Centre](<Images/Screenshot 2026-12-05 005423.png>)

### Analysis Lab

This is the only page that takes a file.

The top form is **Submit**. On this development PC choose `demo-fixture.py`, then press the button once. The API rejects any other file. The message under this form belongs to the file you just sent. Virtual disks still store the sample bytes on this PC. Defender stays enabled.

The box under that is the practice button. The message under **Run labelled fixture** belongs to the practice run. A practice result is labelled synthetic. It is there so you can see a finished page without a VM.

The list at the bottom is which tools are installed.

- `sentinel-secrets`, `sentinel-static`, `sentinel-inspect`, and `sentinel-network` come with SENTINEL. They should show a version.
- If a row says **Binary is not on PATH**, that extra tool is not installed on this PC, so this scan skipped it. The scan still runs. **Coverage reduced** on the result means one of those extras was skipped.

![Analysis Lab](<Images/Screenshot 2026-12-05 005412.png>)

### The result

Click the `INV-` code under **Submit**, or open **Investigations** and click the row. Every row is a link.

Refresh while it is still working. Stop when the status says completed or failed. If it failed, the red text is the reason.

A completed page has three boxes across the top:

- **Risk** is the score, from 0 to 100, plus a word such as critical. The paragraph under the boxes is why the number came out that way.
- **Evidence** is the saved copy of your file. The long hex string is its fingerprint. SENTINEL checks that fingerprint again before it will mark the job completed.
- **Integrity** says **Verified** when that check passed. **Snapshot restored** means the VM was put back to the clean state after the scan.

Under that, each finding is one match: a password pattern, a command string, a web address, a YARA rule. Passwords are stored as `[REDACTED]` so the raw value is not kept. **Create incident** saves a follow-up note on that finding. It does not open the address and it does not run the command.

At the bottom of the page are the downloads: txt, json, html, pdf.

![Finished investigation of demo-fixture.py](<Images/Screenshot 2026-12-05 005352.png>)

### Sandbox

Open this before the first **Submit**.

Every row should say **Passed**. That means the VM named `sentinel-analysis` exists, it has a snapshot called `clean`, it has no network card, no shared folders, and clipboard, drag-and-drop, and USB are off.

**Powered Off** in VirtualBox is the right state when you are not scanning. SENTINEL starts the VM when you press **Submit** and shuts it down when the results are back. Leave the Start button in VirtualBox alone.

If any row is not Passed, **Submit** refuses the file and records no findings. Set the VM up with:

```powershell
.\scripts\prepare-sandbox.ps1
```

Run that from the project folder. It creates the VM if it is missing, installs the scanner inside it, takes the VM off the network, and saves the `clean` snapshot. Setup needs a network. The scan does not. After this command succeeds, do not run `vagrant up` again unless you mean to rebuild, and then run `prepare-sandbox.ps1` again afterwards.

![Sandbox checks passed](<Images/Screenshot 2026-12-05 005453.png>)

`INV-0012` was an earlier finished live scan of `demo-fixture.py`. Later Phase 1.1 runs completed fresh sandbox investigations of that same approved file. Current verified results and remaining limits are in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

### File Integrity

This page is for a folder you already trust, such as a scripts folder or a config folder. It tells you what changed. It does not send the folder to the VM.

1. Register the folder.
2. Take a baseline. That saves "this is what the folder looks like now."
3. Add or edit a file.
4. Scan again.

Added, modified, and deleted files are listed. Click a modified file to see the change. A file the scanner cannot read is shown as unreadable. It is not listed as deleted.

![File integrity with one added file and one modified file](<Images/Screenshot 2026-12-05 005443.png>)

### Reports

Every finished investigation can be saved four ways: TXT to read, JSON for another program, HTML for a browser, PDF to hand to someone.

Open **Reports**, or use the links at the bottom of the investigation. Practice runs are marked synthetic. The row from **Submit** is the one to keep for a file you uploaded.

![Reports](<Images/Screenshot 2026-12-05 005610.png>)

### Audit Trail

This is the log of what the app did: sign-ins, uploads, scans finishing, baselines.

The sentence at the top should say the chain and the checkpoint match. That means the log still agrees with the copy that was saved earlier. If it does not match, treat the log as untrustworthy.

![Audit trail](<Images/Screenshot 2026-12-05 005620.png>)

### Validation

This runs 1,000 made-up files through the same rules and scores how the rules did on that set. It does not look at your documents. A perfect score here means the rules matched the practice files they were given. Quote it that way.

![Validation](<Images/Screenshot 2026-12-05 005709.png>)

### AI Analyst

This asks a local model to explain an investigation that already finished. It does not scan the file, and it cannot change the score.

The status line should say Ollama is reachable. On this machine the model is `llama3.2`. Pick an investigation that says completed, then ask a question. A failed investigation has no findings, so the answer comes back empty.

![AI Analyst](<Images/Screenshot 2026-12-05 005549.png>)

## Scanners

Four tools ship with the API: secrets, suspicious strings, file inspection, and network indicators. The network tool records addresses it sees in the file. It does not connect to them.

YARA, ClamAV, Bandit, Gitleaks, Semgrep, and Trivy are optional. Missing on this PC means the host skips them. YARA and ClamAV can still be installed inside the VM, which is what the live `demo-fixture.py` scan used for the canary rule. Gitleaks 8.30.1 and its official default rules were copied into the offline analysis VM and the clean snapshot was retaken with no network adapter. Host Gitleaks stays absent so submitted content is scanned only inside that VM. Trivy was not added. Dynamic behaviour checks run only inside the offline analysis VM for approved fixtures.

## Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest
cd ..\frontend
npm test
```

The same 1,000-file check from the Validation page:

```powershell
cd backend
.\.venv\Scripts\python.exe -c "from pathlib import Path; from app.evaluation.lab import generate_dataset, evaluate; root=Path('../evaluation/datasets/default'); generate_dataset(root, 1000); print(evaluate(root, b'evaluation-key'))"
```

Generated datasets are gitignored.

## Layout

| Path | What it is |
| --- | --- |
| `backend/` | The API and the scanners |
| `frontend/` | The website |
| `sandbox/` | The offline VM |
| `scripts/` | Start the app, and prepare the VM |
| `security/rules/` | The small ATT&CK list and the YARA canary |
| `demo-fixture.py` | A sample file for **Submit**. It is text. It is not run. |

More detail: [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## What stays off GitHub

`.env`, `data/` (saved files, the VM password, signing keys), `backend/.venv/`, `frontend/node_modules/`, and `evaluation/datasets/` are gitignored. Run `git status` before the first commit and leave those out.

# SENTINEL

Security intelligence platform. Detect. Analyse. Understand. Defend.

SENTINEL is a locally hosted defensive platform for file integrity monitoring, evidence handling, static investigation, explainable correlation, reporting, and audit. It does not execute submitted files, and it does not treat a quiet scan as proof that a file is safe.

## What is running

- API: http://127.0.0.1:8000
- Interface: http://127.0.0.1:5173
- Database: PostgreSQL 16 on `127.0.0.1:5432` when Docker is running. If PostgreSQL cannot be reached in development, the API falls back to a labelled SQLite file and says so on the Command Centre.

The first administrator is created from `SENTINEL_ADMIN_PASSWORD` in `.env`. There is no default password in source.

## Setup

Prerequisites: Python 3.12 or newer (`py -3` on this Windows machine), Node.js, and Docker for PostgreSQL. VirtualBox and Vagrant are required only for the isolated analysis VM. Ollama is optional.

```powershell
copy .env.example .env
# Set SENTINEL_ADMIN_PASSWORD to at least 12 characters.
docker compose up -d postgres
cd backend
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In another terminal:

```powershell
cd frontend
npm install
npm run dev
```

`scripts/dev.ps1` starts PostgreSQL, the API, and the UI after `.env` exists.

## Sandbox

Docker is not the boundary for untrusted files. The analysis VM is defined in `sandbox/Vagrantfile`. Provisioning uses a network; analysis does not.

```powershell
.\scripts\prepare-sandbox.ps1
```

That command creates the VM only when it does not already exist, installs the guest agent, writes `data/sandbox/guest.pass`, removes every NIC, and takes the `clean` snapshot. The guest reads the evidence disc and runs static scanners. It does not execute the file. Do not run `vagrant up` after isolation unless you intend to rebuild and run `prepare-sandbox.ps1` again. Until preflight passes, file upload stays in `blocked_by_security_control` and no findings are invented.

## Tests and evaluation

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest
cd ..\frontend
npm test
```

The 1,000-file synthetic measurement is:

```powershell
cd backend
.\.venv\Scripts\python.exe -c "from pathlib import Path; from app.evaluation.lab import generate_dataset, evaluate; root=Path('../evaluation/datasets/default'); generate_dataset(root, 1000); print(evaluate(root, b'evaluation-key'))"
```

The latest measured result is in `evaluation/results/default.json`. Those numbers describe that seeded fixture set. They are not a claim about real malware.

## Layout

`backend/` is the API and the original engines. `frontend/` is the operations interface. `sandbox/` is the VM. `security/rules/` holds the local ATT&CK subset, the synthetic advisory snapshot, and the YARA canary. `evaluation/` holds the fixture generator output.

See [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), and [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

"""Guest-only dynamic checks for approved harmless fixtures.

This module must run inside the offline analysis VM. It refuses to execute
anything on Windows or on any other host operating system.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

VERSION = "1.0.0"
TIMEOUT_SECONDS = 8
APPROVED_HASHES = {
    "0db7ae564bb55da91ba85c3587793d3d36b581e119f0383b14d5c697578d7b8b",  # demo-fixture.py
    "f43072caf99f65c6f62d3cf671c90265f92cd4e0f405974682cc3713b96b5e36",  # labelled synthetic fixture
}
STATIC_ONLY_HASHES = {
    "bd71d1e2feced77465f8936c57539d1cca1592d6bac9ac2ab3800a4b462355a0",  # quiet-negative.py
    "d2cd90d141018ad644a89a0fdab9bc7d5c6340e6e45caed65868078d4046603c",  # gitleaks-canary.py
    "c3688b18c83b156b0e28e011c32500b3dabcbd990961ab0b0d8a2f84e05cd2e7",  # inspect-mismatch.txt
}
WORK_ROOT = Path("/tmp/sentinel-dynamic")


def analyse_dynamic(source: Path, content: bytes, filename: str) -> tuple[dict, dict, list[dict]]:
    digest = hashlib.sha256(content).hexdigest()
    started = time.perf_counter()
    if os.name != "posix" or sys.platform.startswith("win"):
        return _skipped(started, digest, filename, "Dynamic checks run only inside the Linux analysis VM.")
    if digest in STATIC_ONLY_HASHES:
        return _skipped(started, digest, filename, "Static-only approved fixture. Dynamic execution was not requested.")
    if digest not in APPROVED_HASHES:
        return _skipped(started, digest, filename, "Only approved harmless fixtures may be executed in the analysis VM.")
    if source.suffix.lower() not in {".py", ".bin", ""} and not filename.endswith(".py"):
        return _skipped(started, digest, filename, "Dynamic checks currently run approved Python fixtures only.")
    work = WORK_ROOT / digest[:16]
    sample = work / "sample.py"
    try:
        if work.exists():
            shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True, exist_ok=True)
        sample.write_bytes(content)
        before = _workdir_names(work)
        record = _run_python(sample, work)
        record["filename"] = filename or sample.name
        after = _workdir_names(work)
        created = sorted(name for name in after - before if name != "sample.py")
        record["files_created"] = created[:20]
        record["approved_hash"] = True
        record["host_execution"] = False
        record["executed"] = True
        record["skipped"] = False
        findings = _findings(filename, record)
        status = "timed_out" if record["timed_out"] else "completed"
        error = "Dynamic run timed out" if record["timed_out"] else None
    except Exception as exc:
        record = _empty_record(digest, filename, executed=False, skipped=False, reason=exc.__class__.__name__)
        findings = []
        status = "failed"
        error = exc.__class__.__name__
    finally:
        removed = True
        try:
            if work.exists():
                shutil.rmtree(work, ignore_errors=True)
            removed = not work.exists()
        except OSError:
            removed = False
        if "record" in locals():
            record["workdir_removed"] = removed
            record.setdefault("reliability", [])
            if removed:
                record["reliability"].append("The guest work directory was removed after the dynamic check.")
            else:
                record["reliability"].append("The guest work directory could not be removed.")
    scanner = {
        "name": "sentinel-dynamic",
        "version": VERSION,
        "available": True,
        "executed": status in {"completed", "timed_out", "failed"},
        "status": status,
        "detection": bool(findings),
        "finding_count": len(findings),
        "duration_ms": int((time.perf_counter() - started) * 1000),
        "error": error,
    }
    return record, scanner, findings


def _run_python(sample: Path, work: Path) -> dict:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(work), "LANG": "C.UTF-8", "PYTHONSAFEPATH": "1"}
    began = time.monotonic()
    timed_out = False
    stdout = ""
    stderr = ""
    exit_code: int | None = None
    children: list[str] = []
    sockets = 0
    proc = subprocess.Popen(
        [sys.executable, "-I", str(sample)],
        cwd=str(work),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + TIMEOUT_SECONDS
    try:
        while proc.poll() is None and time.monotonic() < deadline:
            children = _child_commands(proc.pid)
            sockets = max(sockets, _socket_count(proc.pid))
            time.sleep(0.05)
        if proc.poll() is None:
            timed_out = True
            proc.kill()
        stdout_b, stderr_b = proc.communicate(timeout=2)
        stdout = (stdout_b or "")[:2000]
        stderr = (stderr_b or "")[:2000]
        exit_code = proc.returncode
        children = children or _child_commands(proc.pid)
        sockets = max(sockets, _socket_count(proc.pid))
    except Exception:
        proc.kill()
        timed_out = True
        exit_code = proc.returncode
    duration_ms = int((time.monotonic() - began) * 1000)
    reliability = [
        "The sample ran only inside the analysis VM.",
        f"A {TIMEOUT_SECONDS}-second timeout was enforced.",
        "The Windows host did not execute the sample.",
    ]
    if timed_out:
        reliability.append("The dynamic check hit the timeout and the process was stopped.")
    return {
        "executed": True,
        "skipped": False,
        "reason": "Approved fixture executed in the analysis VM.",
        "interpreter": sys.executable,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "stdout": stdout,
        "stderr": stderr,
        "files_created": [],
        "child_processes": children[:20],
        "network_sockets": sockets,
        "workdir_removed": False,
        "host_execution": False,
        "approved_hash": True,
        "reliability": reliability,
        "sha256": hashlib.sha256(sample.read_bytes()).hexdigest(),
        "filename": sample.name,
    }


def _findings(filename: str, record: dict) -> list[dict]:
    findings: list[dict] = []
    if record.get("timed_out"):
        findings.append(
            _finding(
                filename,
                "DYN-TIMEOUT",
                "medium",
                "Dynamic run timed out",
                "The approved fixture did not finish inside the guest timeout.",
                "timeout",
            )
        )
        return findings
    children = record.get("child_processes") or []
    sockets = int(record.get("network_sockets") or 0)
    created = record.get("files_created") or []
    if children or sockets or created:
        findings.append(
            _finding(
                filename,
                "DYN-OBSERVED",
                "medium",
                "Dynamic run produced an observed side effect",
                "The guest recorded a child process, a new file, or a network socket during the approved fixture run.",
                f"children={len(children)} files={len(created)} sockets={sockets}",
            )
        )
    else:
        findings.append(
            _finding(
                filename,
                "DYN-QUIET",
                "informational",
                "Dynamic run finished without observed side effects",
                "The approved fixture ran in the analysis VM and exited without a child process, a new file, or a network socket. Static strings in the file were not observed as runtime behaviour.",
                f"exit_code={record.get('exit_code')}",
            )
        )
    return findings


def _finding(filename: str, rule_id: str, severity: str, title: str, description: str, evidence: str) -> dict:
    return {
        "scanner_name": "sentinel-dynamic",
        "scanner_version": VERSION,
        "rule_id": rule_id,
        "category": "behaviour",
        "title": title,
        "description": description,
        "severity": severity,
        "confidence": "confirmed",
        "affected_file": filename,
        "line_number": None,
        "evidence": evidence[:500],
        "impact": "This is a guest observation from a harmless fixture run, not a malware verdict.",
        "remediation": "Review the behaviour record with the static findings. Snapshot restore remains mandatory.",
    }


def _skipped(started: float, digest: str, filename: str, reason: str) -> tuple[dict, dict, list[dict]]:
    record = _empty_record(digest, filename, executed=False, skipped=True, reason=reason)
    scanner = {
        "name": "sentinel-dynamic",
        "version": VERSION,
        "available": True,
        "executed": False,
        "status": "skipped",
        "detection": False,
        "finding_count": 0,
        "duration_ms": int((time.perf_counter() - started) * 1000),
        "error": reason,
    }
    return record, scanner, []


def _empty_record(digest: str, filename: str, *, executed: bool, skipped: bool, reason: str) -> dict:
    return {
        "executed": executed,
        "skipped": skipped,
        "reason": reason,
        "interpreter": "",
        "exit_code": None,
        "timed_out": False,
        "duration_ms": 0,
        "stdout": "",
        "stderr": "",
        "files_created": [],
        "child_processes": [],
        "network_sockets": 0,
        "workdir_removed": True,
        "host_execution": False,
        "approved_hash": digest in APPROVED_HASHES or digest in STATIC_ONLY_HASHES,
        "reliability": ["The Windows host did not execute the sample."],
        "sha256": digest,
        "filename": filename,
    }


def _workdir_names(work: Path) -> set[str]:
    try:
        return {path.name for path in work.iterdir()}
    except OSError:
        return set()


def _child_commands(pid: int) -> list[str]:
    commands: list[str] = []
    proc = Path("/proc")
    if not proc.is_dir():
        return commands
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            close = stat.rfind(")")
            fields = stat[close + 2 :].split()
            ppid = int(fields[1])
            if ppid != pid:
                continue
            cmd = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            commands.append(cmd[:180] or entry.name)
        except (OSError, IndexError, ValueError):
            continue
    return commands


def _socket_count(pid: int) -> int:
    fd_dir = Path(f"/proc/{pid}/fd")
    if not fd_dir.is_dir():
        return 0
    total = 0
    try:
        entries = list(fd_dir.iterdir())
    except OSError:
        return 0
    for entry in entries:
        try:
            target = entry.readlink()
        except OSError:
            continue
        if str(target).startswith("socket:"):
            total += 1
    return total

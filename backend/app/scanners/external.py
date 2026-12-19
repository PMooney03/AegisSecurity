from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from app.core.redact import redact_text
from app.scanners.base import FindingDraft, ScannerHealth

def _project_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "sandbox" / "rules" / "sentinel.yar").exists():
            return parent
    return here.parents[3]


ROOT = _project_root()


GUEST_GITLEAKS = Path("/opt/sentinel/bin/gitleaks")
GUEST_GITLEAKS_CONFIG = Path("/opt/sentinel/bin/gitleaks.toml")


def gitleaks_binary() -> str | None:
    found = shutil.which("gitleaks")
    if found:
        return found
    if GUEST_GITLEAKS.is_file():
        return str(GUEST_GITLEAKS)
    return None


def tool_health(command: str, version_args: list[str] | None = None) -> ScannerHealth:
    path = gitleaks_binary() if command == "gitleaks" else shutil.which(command)
    if not path:
        return ScannerHealth(command, "not-installed", False, "Binary is not on PATH")
    try:
        completed = subprocess.run(
            [path, *(version_args or ["--version"])],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        version = (completed.stdout or completed.stderr or "present").strip().splitlines()[0][:120]
        return ScannerHealth(command, version, True, "Binary responded")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ScannerHealth(command, "unknown", True, f"Binary exists but version check failed: {exc.__class__.__name__}")


def run_command(args: list[str], timeout: int) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return None
    except OSError:
        return None


# `yara -s` prints the rule, then one line per matched string: 0xOFFSET:$name: text
_YARA_STRING_OFFSET = re.compile(r"^0x[0-9a-fA-F]+:")


def yara_rule_from_line(line: str) -> str | None:
    text = line.strip()
    if not text:
        return None
    parts = text.split()
    rule = parts[0]
    if _YARA_STRING_OFFSET.match(rule) or len(parts) < 2:
        return None
    return rule[:128]


def findings_from_yara_output(stdout: str, filename: str, version: str) -> list[FindingDraft]:
    findings = []
    for line in stdout.splitlines():
        rule = yara_rule_from_line(line)
        if rule is None:
            continue
        findings.append(
            FindingDraft(
                scanner_name="yara",
                scanner_version=version,
                rule_id=rule,
                category="signature",
                title=f"YARA rule {rule} matched",
                description="A local YARA rule matched file content. A rule match is a signature hit, not a conclusion that the file is malware.",
                severity="low" if "Canary" in rule else "high",
                confidence="confirmed",
                affected_file=filename,
                evidence=redact_text(line)[:300],
                impact="The matched pattern is present in the file.",
                remediation="Review the rule and the matched bytes in an isolated environment.",
            )
        )
    return findings


def scan_yara(path: Path, timeout: int) -> tuple[str, list[FindingDraft], str | None]:
    health = tool_health("yara")
    if not health.available:
        return "unavailable", [], health.detail
    rules = ROOT / "sandbox" / "rules" / "sentinel.yar"
    if not rules.exists():
        return "failed", [], "YARA rules file is missing"
    binary = shutil.which("yara")
    completed = run_command([binary or "yara", "-s", str(rules), str(path)], timeout)
    if completed is None:
        return "timed_out", [], "YARA timed out"
    if completed.returncode not in (0, 1):
        return "failed", [], redact_text(completed.stderr)[:400]
    return "completed", findings_from_yara_output(completed.stdout, path.name, health.version), None


def scan_clamav(path: Path, timeout: int) -> tuple[str, list[FindingDraft], str | None]:
    health = tool_health("clamscan", ["--version"])
    if not health.available:
        return "unavailable", [], health.detail
    binary = shutil.which("clamscan")
    command = [binary or "clamscan", "--no-summary"]
    local_db = Path("/opt/sentinel/clamdb")
    if local_db.is_dir() and any(local_db.glob("*.cvd")):
        command.extend(["--database", str(local_db)])
    command.append(str(path))
    completed = run_command(command, timeout)
    if completed is None:
        return "timed_out", [], "ClamAV timed out"
    findings = []
    for line in (completed.stdout or "").splitlines():
        if "FOUND" not in line:
            continue
        findings.append(
            FindingDraft(
                scanner_name="clamscan",
                scanner_version=health.version,
                rule_id=line.split(":", 1)[-1].strip()[:120],
                category="signature",
                title="ClamAV signature match",
                description="ClamAV reported a signature match. SENTINEL does not execute the file.",
                severity="critical",
                confidence="confirmed",
                affected_file=path.name,
                evidence=redact_text(line)[:300],
                impact="A known-signature engine reported a match.",
                remediation="Quarantine the file and review the signature name.",
            )
        )
    if completed.returncode not in (0, 1):
        return "failed", findings, redact_text(completed.stderr)[:400] or "ClamAV failed"
    return "completed", findings, None


def scan_bandit(path: Path, timeout: int) -> tuple[str, list[FindingDraft], str | None]:
    if path.suffix.lower() != ".py":
        return "skipped", [], "Bandit only analyses Python"
    health = tool_health("bandit", ["--version"])
    if not health.available:
        return "unavailable", [], health.detail
    binary = shutil.which("bandit")
    completed = run_command([binary or "bandit", "-f", "json", "-q", str(path)], timeout)
    if completed is None:
        return "timed_out", [], "Bandit timed out"
    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        return "failed", [], "Bandit returned malformed JSON"
    findings = []
    for item in payload.get("results", []):
        findings.append(
            FindingDraft(
                scanner_name="bandit",
                scanner_version=health.version,
                rule_id=str(item.get("test_id", "bandit")),
                category="suspicious_indicator",
                title=str(item.get("test_name", "Bandit finding")),
                description=redact_text(str(item.get("issue_text", "")))[:800],
                severity=_bandit_severity(str(item.get("issue_severity", "LOW"))),
                confidence="potential",
                affected_file=path.name,
                line_number=item.get("line_number"),
                evidence=redact_text(str(item.get("code", "")))[:400],
                impact="Bandit reports a Python security pattern. It is not a malware verdict.",
                remediation=redact_text(str(item.get("issue_text", "Review the finding.")))[:400],
            )
        )
    return "completed", findings, None


def gitleaks_scan_args(binary: str, path: Path, report: Path) -> list[str]:
    args = [
        binary,
        "dir",
        "--no-banner",
        "--redact=100",
        "--report-format",
        "json",
        "--report-path",
        str(report),
        "--exit-code",
        "0",
    ]
    if GUEST_GITLEAKS_CONFIG.is_file():
        args.extend(["--config", str(GUEST_GITLEAKS_CONFIG)])
    args.append(str(path))
    return args


def scan_gitleaks(path: Path, timeout: int) -> tuple[str, list[FindingDraft], str | None]:
    health = tool_health("gitleaks", ["version"])
    if not health.available:
        return "unavailable", [], health.detail
    binary = gitleaks_binary()
    if not binary:
        return "unavailable", [], "Binary is not on PATH"
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        completed = run_command(gitleaks_scan_args(binary, path, report), timeout)
        if completed is None:
            return "timed_out", [], "Gitleaks timed out"
        if completed.returncode != 0:
            return "failed", [], redact_text(completed.stderr or completed.stdout or "Gitleaks failed")[:400]
        if not report.exists():
            return "failed", [], "Gitleaks did not write a report"
        try:
            payload = json.loads(report.read_text(encoding="utf-8") or "[]")
        except json.JSONDecodeError:
            return "failed", [], "Gitleaks returned malformed JSON"
    findings = []
    for item in payload if isinstance(payload, list) else []:
        rule = str(item.get("RuleID", "gitleaks"))
        findings.append(
            FindingDraft(
                scanner_name="gitleaks",
                scanner_version=health.version,
                rule_id=rule,
                category="secret",
                title=f"Gitleaks rule {rule}",
                description="Gitleaks reported a secret pattern. The matched secret was discarded before this finding was stored.",
                severity="high",
                confidence="potential",
                affected_file=path.name,
                line_number=item.get("StartLine"),
                evidence="[REDACTED:gitleaks]",
                impact="A secret pattern may be present. It was not validated against any service.",
                remediation="Rotate the credential if it is real and remove it from the file history.",
            )
        )
    return "completed", findings, None


def _bandit_severity(value: str) -> str:
    return {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}.get(value.upper(), "low")

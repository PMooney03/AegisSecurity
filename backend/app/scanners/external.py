from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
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
GUEST_BANDIT = Path("/opt/sentinel/bin/bandit")
GUEST_SEMGREP = Path("/opt/sentinel/bin/semgrep")
GUEST_SEMGREP_RULES = Path("/opt/sentinel/semgrep-rules")
GUEST_TRIVY = Path("/opt/sentinel/bin/trivy")
GUEST_YARA_RULES = Path("/opt/sentinel/sandbox/rules/sentinel.yar")
GUEST_CLAMDB = Path("/opt/sentinel/clamdb")
SYSTEM_CLAMDB = Path("/var/lib/clamav")
TRIVY_DB_MISSING = "Trivy vulnerability database is missing"
SEMGREP_RULES_MISSING = "Semgrep offline rules are missing"
CLAMAV_STALE_DAYS = 7
_CLAMAV_DATE = re.compile(
    r"/[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}"
)


def gitleaks_binary() -> str | None:
    found = shutil.which("gitleaks")
    if found:
        return found
    if GUEST_GITLEAKS.is_file():
        return str(GUEST_GITLEAKS)
    return None


def bandit_binary() -> str | None:
    found = shutil.which("bandit")
    if found:
        return found
    if GUEST_BANDIT.is_file():
        return str(GUEST_BANDIT)
    return None


def trivy_binary() -> str | None:
    found = shutil.which("trivy")
    if found:
        return found
    if GUEST_TRIVY.is_file():
        return str(GUEST_TRIVY)
    return None


def semgrep_binary() -> str | None:
    found = shutil.which("semgrep")
    if found:
        return found
    if GUEST_SEMGREP.is_file():
        return str(GUEST_SEMGREP)
    return None


def semgrep_offline_env() -> dict[str, str]:
    env = os.environ.copy()
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    return env


def clamscan_database_dir() -> Path | None:
    if GUEST_CLAMDB.is_dir() and (any(GUEST_CLAMDB.glob("*.cvd")) or any(GUEST_CLAMDB.glob("*.cld"))):
        return GUEST_CLAMDB
    return None


def clamscan_version_args() -> list[str]:
    args: list[str] = []
    database = clamscan_database_dir()
    if database is not None:
        args.extend(["--database", str(database)])
    args.append("--version")
    return args


def semgrep_rules_dir() -> Path | None:
    if GUEST_SEMGREP_RULES.is_dir() and any(GUEST_SEMGREP_RULES.glob("*.yaml")):
        return GUEST_SEMGREP_RULES
    if GUEST_SEMGREP_RULES.is_dir() and any(GUEST_SEMGREP_RULES.glob("*.yml")):
        return GUEST_SEMGREP_RULES
    local = ROOT / "data" / "sandbox" / "tools" / "semgrep-linux"
    if (local / "aegis-offline.yaml").is_file():
        return local
    return None


def _gitleaks_health() -> ScannerHealth:
    last = tool_health("gitleaks", ["version"])
    for _ in range(2):
        if last.available or "TimeoutExpired" not in (last.detail or ""):
            return last
        last = tool_health("gitleaks", ["version"])
    return last


def tool_health(command: str, version_args: list[str] | None = None) -> ScannerHealth:
    if command == "gitleaks":
        path = gitleaks_binary()
    elif command == "bandit":
        path = bandit_binary()
    elif command == "trivy":
        path = trivy_binary()
    elif command == "semgrep":
        path = semgrep_binary()
    else:
        path = shutil.which(command)
    if not path:
        return ScannerHealth(command, "not-installed", False, "Binary is not on PATH")
    timeout = 45 if command == "semgrep" else 15
    env = semgrep_offline_env() if command == "semgrep" else None
    args = version_args
    if command == "clamscan" and args is None:
        args = clamscan_version_args()
    try:
        completed = subprocess.run(
            [path, *(args or ["--version"])],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
        if completed.returncode != 0:
            return ScannerHealth(command, "unknown", False, "Version check failed")
        version = (completed.stdout or completed.stderr or "").strip().splitlines()
        if not version:
            return ScannerHealth(command, "unknown", False, "Version check returned no version")
        return ScannerHealth(command, version[0][:120], True, "Version check succeeded")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ScannerHealth(command, "unknown", False, f"Version check failed: {exc.__class__.__name__}")


def run_command(args: list[str], timeout: int, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, env=env)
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


def yara_rules_path() -> Path:
    if GUEST_YARA_RULES.is_file():
        return GUEST_YARA_RULES
    return ROOT / "sandbox" / "rules" / "sentinel.yar"


def scan_yara(path: Path, timeout: int) -> tuple[str, list[FindingDraft], str | None]:
    health = tool_health("yara")
    if not health.available:
        return "unavailable", [], health.detail
    rules = yara_rules_path()
    if not rules.exists():
        return "failed", [], "YARA rules file is missing"
    binary = shutil.which("yara")
    completed = run_command([binary or "yara", "-s", str(rules), str(path)], timeout)
    if completed is None:
        return "timed_out", [], "YARA timed out"
    if completed.returncode not in (0, 1):
        return "failed", [], redact_text(completed.stderr)[:400]
    return "completed", findings_from_yara_output(completed.stdout, path.name, health.version), None


def clamav_database_files() -> list[Path]:
    files: list[Path] = []
    folders = (GUEST_CLAMDB,) if clamscan_database_dir() is not None else (GUEST_CLAMDB, SYSTEM_CLAMDB)
    for folder in folders:
        if folder.is_dir():
            files.extend(sorted(folder.glob("*.cvd")))
            files.extend(sorted(folder.glob("*.cld")))
    return files


def parse_clamav_signature_date(version: str) -> datetime | None:
    match = _CLAMAV_DATE.search(version or "")
    if not match:
        return None
    text = match.group(0)[1:]
    text = re.sub(r"\s+", " ", text)
    try:
        parsed = datetime.strptime(text, "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc)


def clamav_database_status(version: str) -> tuple[str, str | None]:
    files = clamav_database_files()
    if not files:
        return "missing", "ClamAV signature database is missing"
    signed = parse_clamav_signature_date(version)
    if signed is not None:
        age_days = (datetime.now(timezone.utc) - signed).total_seconds() / 86400
    else:
        newest = max(path.stat().st_mtime for path in files)
        age_days = (time.time() - newest) / 86400
    if age_days > CLAMAV_STALE_DAYS:
        return "stale", "ClamAV signature database is stale"
    return "fresh", None


def scan_clamav(path: Path, timeout: int) -> tuple[str, list[FindingDraft], str | None]:
    health = tool_health("clamscan", clamscan_version_args())
    if not health.available:
        return "unavailable", [], health.detail
    db_state, db_error = clamav_database_status(health.version)
    if db_state == "missing":
        return "failed", [], db_error
    binary = shutil.which("clamscan")
    command = [binary or "clamscan", "--no-summary"]
    database = clamscan_database_dir()
    if database is not None:
        command.extend(["--database", str(database)])
    command.append(str(path))
    completed = run_command(command, timeout)
    if completed is None:
        return "timed_out", [], "ClamAV timed out"
    stderr = (completed.stderr or "").lower()
    if "older than" in stderr or "outdated" in stderr:
        db_state, db_error = "stale", "ClamAV signature database is stale"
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
                description="ClamAV reported a signature match. Aegis Security does not execute the file.",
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
    if db_state == "stale":
        return "completed", findings, db_error
    return "completed", findings, None


def scan_bandit(path: Path, timeout: int) -> tuple[str, list[FindingDraft], str | None]:
    if path.suffix.lower() != ".py":
        return "skipped", [], "Bandit only analyses Python"
    health = tool_health("bandit", ["--version"])
    if not health.available:
        return "unavailable", [], health.detail
    binary = bandit_binary()
    if not binary:
        return "unavailable", [], "Binary is not on PATH"
    completed = run_command([binary, "-f", "json", "-q", str(path)], timeout)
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
    health = _gitleaks_health()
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


def trivy_cache_dirs() -> list[Path]:
    dirs = [
        Path("/opt/sentinel/trivy-cache"),
        Path("/opt/sentinel/trivy"),
        Path("/home/sentinel/.cache/trivy"),
        Path("/home/sentinel/.local/share/trivy"),
    ]
    home_cache = Path.home() / ".cache" / "trivy"
    if home_cache not in dirs:
        dirs.append(home_cache)
    return dirs


def trivy_database_files() -> list[Path]:
    files: list[Path] = []
    for folder in trivy_cache_dirs():
        if not folder.is_dir():
            continue
        for candidate in (folder / "db" / "trivy.db", folder / "trivy.db"):
            if candidate.is_file() and candidate.stat().st_size > 0:
                files.append(candidate)
        db_dir = folder / "db"
        if db_dir.is_dir():
            metadata = db_dir / "metadata.json"
            if metadata.is_file() and metadata.stat().st_size > 0:
                files.append(metadata)
    return files


def trivy_scan_args(binary: str, path: Path) -> list[str]:
    args = [
        binary,
        "fs",
        "--skip-db-update",
        "--skip-java-db-update",
        "--offline-scan",
        "--skip-check-update",
        "--format",
        "json",
        "--quiet",
        "--scanners",
        "vuln",
    ]
    for folder in trivy_cache_dirs():
        if (folder / "db" / "trivy.db").is_file() or (folder / "trivy.db").is_file():
            args.extend(["--cache-dir", str(folder)])
            break
    args.append(str(path))
    return args


def findings_from_trivy_payload(payload: dict, filename: str, version: str) -> list[FindingDraft]:
    findings = []
    for result in payload.get("Results") or []:
        if not isinstance(result, dict):
            continue
        for item in result.get("Vulnerabilities") or []:
            if not isinstance(item, dict):
                continue
            vuln_id = str(item.get("VulnerabilityID") or "trivy")[:120]
            package = str(item.get("PkgName") or "")
            title = str(item.get("Title") or f"Trivy vulnerability {vuln_id}")[:240]
            findings.append(
                FindingDraft(
                    scanner_name="trivy",
                    scanner_version=version,
                    rule_id=vuln_id,
                    category="vulnerability",
                    title=title,
                    description="Trivy reported a vulnerability from a local database. A database match is not a malware verdict, and detection is not verified.",
                    severity=_trivy_severity(str(item.get("Severity") or "UNKNOWN")),
                    confidence="potential",
                    affected_file=filename,
                    evidence=redact_text(f"{vuln_id} {package}".strip())[:300],
                    impact="A local vulnerability database listed this package or file.",
                    remediation="Review the package version against the local vulnerability record.",
                )
            )
    return findings


def scan_trivy(path: Path, timeout: int) -> tuple[str, list[FindingDraft], str | None]:
    health = tool_health("trivy", ["--version"])
    if not health.available:
        return "unavailable", [], health.detail
    binary = trivy_binary()
    if not binary:
        return "unavailable", [], "Binary is not on PATH"
    if not trivy_database_files():
        return "failed", [], TRIVY_DB_MISSING
    completed = run_command(trivy_scan_args(binary, path), timeout)
    if completed is None:
        return "timed_out", [], "Trivy timed out"
    combined = f"{completed.stdout or ''}\n{completed.stderr or ''}"
    lowered = combined.lower()
    if "download" in lowered and ("vulnerability db" in lowered or "database" in lowered or "java-db" in lowered):
        return "failed", [], "Trivy attempted a database download. The scan stopped and no database was fetched."
    if "cannot connect" in lowered or "dial tcp" in lowered:
        return "failed", [], "Trivy attempted a network connection. The analysis VM stayed offline and no database was fetched."
    if completed.returncode != 0:
        if "db" in lowered or "database" in lowered or "metadata" in lowered:
            return "failed", [], TRIVY_DB_MISSING
        return "failed", [], redact_text(completed.stderr or completed.stdout or "Trivy failed")[:400]
    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        return "failed", [], "Trivy returned malformed JSON"
    if not isinstance(payload, dict):
        return "failed", [], "Trivy returned malformed JSON"
    return "completed", findings_from_trivy_payload(payload, path.name, health.version), None


def semgrep_scan_args(binary: str, path: Path, rules: Path) -> list[str]:
    # Local --config only. Do not pass registry configs. Metrics and version checks stay off.
    return [
        binary,
        "scan",
        "--config",
        str(rules),
        "--json",
        "--quiet",
        "--metrics",
        "off",
        "--disable-version-check",
        str(path),
    ]


def findings_from_semgrep_payload(payload: dict, filename: str, version: str) -> list[FindingDraft]:
    findings = []
    for item in payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id") or "semgrep")[:120]
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        message = str((extra or {}).get("message") or check_id)[:240]
        severity = str((extra or {}).get("severity") or "WARNING")
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        line_number = start.get("line") if isinstance(start, dict) else None
        findings.append(
            FindingDraft(
                scanner_name="semgrep",
                scanner_version=version,
                rule_id=check_id,
                category="suspicious_indicator",
                title=f"Semgrep rule {check_id}",
                description=redact_text(message)[:800],
                severity=_semgrep_severity(severity),
                confidence="potential",
                affected_file=filename,
                line_number=line_number if isinstance(line_number, int) else None,
                evidence=redact_text(str((extra or {}).get("lines") or check_id))[:400],
                impact="Semgrep reported a local offline rule match. It is not a malware verdict.",
                remediation="Review the matched pattern in an isolated environment.",
            )
        )
    return findings


def scan_semgrep(path: Path, timeout: int) -> tuple[str, list[FindingDraft], str | None]:
    health = tool_health("semgrep", ["--version"])
    if not health.available:
        return "unavailable", [], health.detail
    binary = semgrep_binary()
    if not binary:
        return "unavailable", [], "Binary is not on PATH"
    rules = semgrep_rules_dir()
    if rules is None:
        return "failed", [], SEMGREP_RULES_MISSING
    completed = run_command(semgrep_scan_args(binary, path, rules), timeout, env=semgrep_offline_env())
    if completed is None:
        return "timed_out", [], "Semgrep timed out"
    combined = f"{completed.stdout or ''}\n{completed.stderr or ''}"
    lowered = combined.lower()
    if "download" in lowered and ("rule" in lowered or "registry" in lowered):
        return "failed", [], "Semgrep attempted a rules download. The scan stopped and no registry was contacted."
    if "cannot connect" in lowered or "connection error" in lowered or "name or service not known" in lowered:
        return "failed", [], "Semgrep attempted a network connection. The analysis VM stayed offline."
    if completed.returncode not in (0, 1):
        return "failed", [], redact_text(completed.stderr or completed.stdout or "Semgrep failed")[:400]
    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        return "failed", [], "Semgrep returned malformed JSON"
    if not isinstance(payload, dict):
        return "failed", [], "Semgrep returned malformed JSON"
    return "completed", findings_from_semgrep_payload(payload, path.name, health.version), None


def _trivy_severity(value: str) -> str:
    return {"LOW": "low", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}.get(value.upper(), "low")


def _semgrep_severity(value: str) -> str:
    return {"INFO": "low", "WARNING": "medium", "ERROR": "high", "CRITICAL": "critical"}.get(value.upper(), "medium")


def _bandit_severity(value: str) -> str:
    return {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}.get(value.upper(), "low")

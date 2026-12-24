from __future__ import annotations

import ast
from pathlib import Path

from app.core.redact import redact_text
from app.scanners.base import FindingDraft

VERSION = "1.0.0"
MAX_BYTES = 5 * 1024 * 1024

CALLS = {
    "os.system": "Command execution reference",
    "subprocess": "Process creation reference",
    "eval": "Dynamic evaluation reference",
    "exec": "Dynamic execution reference",
    "pickle.loads": "Unsafe deserialisation reference",
    "marshal.loads": "Unsafe deserialisation reference",
    "ctypes": "Native code interface reference",
}

STRING_MARKERS = (
    ("os.system", "command_execution", "Command execution string"),
    ("subprocess", "process_creation", "Process creation string"),
    ("eval(", "dynamic_eval", "Dynamic evaluation string"),
    ("exec(", "dynamic_exec", "Dynamic execution string"),
    ("Invoke-Expression", "command_execution", "PowerShell evaluation string"),
    ("FromBase64String", "encoded_content", "Encoded content string"),
    ("Set-MpPreference", "security_control_modification", "Security product configuration string"),
    ("CurrentVersion\\Run", "persistence", "Persistence location string"),
    ("schtasks", "persistence", "Scheduled task string"),
)


def scan_path(path: Path) -> tuple[list[FindingDraft], bool]:
    data = path.read_bytes()
    truncated = len(data) > MAX_BYTES
    text = data[:MAX_BYTES].decode("utf-8", errors="replace")
    findings: list[FindingDraft] = []
    if path.suffix.lower() == ".py":
        findings.extend(_python(text, path.name))
    findings.extend(_strings(text, path.name))
    if "SENTINEL_CANARY_SUSPICIOUS" in text:
        findings.append(
            FindingDraft(
                scanner_name="sentinel-static",
                scanner_version=VERSION,
                rule_id="canary",
                category="test_indicator",
                title="Aegis Security synthetic canary",
                description="This is a harmless test marker used to check that a signature scanner can see file content. It is not malware.",
                severity="informational",
                confidence="confirmed",
                affected_file=path.name,
                evidence="SENTINEL_CANARY_SUSPICIOUS",
                impact="None. The marker is inert.",
                remediation="No remediation is required for the canary itself.",
            )
        )
    return findings, truncated


def _python(text: str, filename: str) -> list[FindingDraft]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    findings: list[FindingDraft] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        label = next((title for key, title in CALLS.items() if name == key or name.startswith(key + ".")), None)
        if not label:
            continue
        findings.append(
            FindingDraft(
                scanner_name="sentinel-static",
                scanner_version=VERSION,
                rule_id=f"python.call.{name}",
                category="suspicious_indicator",
                title=label,
                description=(
                    f"Python AST found a call to {name}. "
                    "A call of this kind can be legitimate administration or testing. "
                    "It is an indicator, not a malware classification."
                ),
                severity="medium",
                confidence="potential",
                affected_file=filename,
                line_number=getattr(node, "lineno", None),
                evidence=redact_text(_line(text, getattr(node, "lineno", None))),
                impact="If this file were executed, the call could start a process, evaluate code, or load serialised objects.",
                remediation="Review the call site. Prefer safer APIs and remove unexpected execution paths.",
            )
        )
    return findings


def _strings(text: str, filename: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        for marker, rule, title in STRING_MARKERS:
            if marker not in line:
                continue
            findings.append(
                FindingDraft(
                    scanner_name="sentinel-static",
                    scanner_version=VERSION,
                    rule_id=f"text.{rule}",
                    category="suspicious_indicator",
                    title=title,
                    description=(
                        "The file contains a string associated with this behaviour. "
                        "String presence alone is not evidence that the behaviour runs, and it is not a malware verdict."
                    ),
                    severity="medium",
                    confidence="potential",
                    affected_file=filename,
                    line_number=number,
                    evidence=redact_text(stripped)[:500],
                    impact="An analyst should decide whether the reference is documentation, a test, or an unexpected capability.",
                    remediation="Confirm intent. Remove unexpected execution, persistence, or security-control references.",
                )
            )
            break
    return findings


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _line(text: str, number: int | None) -> str:
    if not number:
        return ""
    lines = text.splitlines()
    if number < 1 or number > len(lines):
        return ""
    return lines[number - 1].strip()[:500]

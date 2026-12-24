from __future__ import annotations

import hashlib
import html
import io
from dataclasses import dataclass, field

from app.core.canon import mac_hex
from app.core.redact import redact_text

HEADINGS = [
    "Investigation identifier",
    "Malware verdict",
    "Analysis coverage",
    "Infrastructure security status",
    "Evidence identifier",
    "Analysis date and duration",
    "Original filename",
    "SHA-256 hash",
    "File metadata",
    "Sandbox security validation",
    "Scanners executed",
    "Scanner versions",
    "Scanner coverage and failures",
    "Executive summary",
    "Detailed security findings",
    "Sanitised evidence and line references",
    "Severity and confidence",
    "Indicators of compromise",
    "MITRE ATT&CK mappings",
    "Dependency vulnerabilities",
    "Threat correlation results",
    "Overall risk assessment",
    "Recommended remediation",
    "Evidence integrity verification",
    "Analysis limitations",
    "Sandbox restoration status",
    "Report authentication",
]


@dataclass
class ReportInput:
    investigation_id: str
    evidence_id: str
    analysed_at: str
    duration: str
    filename: str
    sha256: str
    metadata: str
    sandbox: str
    scanners: list[str]
    versions: list[str]
    coverage: str
    summary: str
    findings: list[str]
    evidence_lines: list[str]
    severity_lines: list[str]
    iocs: list[str]
    attack: list[str]
    dependencies: list[str]
    correlations: list[str]
    risk: str
    remediation: list[str]
    integrity: str
    limitations: list[str]
    restoration: str
    origin: str = "real"
    extra_limitations: list[str] = field(default_factory=list)
    malware_verdict: str = "Inconclusive"
    analysis_coverage: str = "Unknown"
    infrastructure_status: str = "Unknown"


def build_txt(report: ReportInput, key: bytes) -> tuple[str, str]:
    sections = {
        "Investigation identifier": report.investigation_id,
        "Malware verdict": report.malware_verdict,
        "Analysis coverage": report.analysis_coverage,
        "Infrastructure security status": report.infrastructure_status,
        "Evidence identifier": report.evidence_id,
        "Analysis date and duration": f"{report.analysed_at} ({report.duration})",
        "Original filename": report.filename,
        "SHA-256 hash": report.sha256,
        "File metadata": report.metadata,
        "Sandbox security validation": report.sandbox,
        "Scanners executed": _lines(report.scanners),
        "Scanner versions": _lines(report.versions),
        "Scanner coverage and failures": report.coverage,
        "Executive summary": report.summary,
        "Detailed security findings": _lines(report.findings),
        "Sanitised evidence and line references": _lines(report.evidence_lines),
        "Severity and confidence": _lines(report.severity_lines),
        "Indicators of compromise": _lines(report.iocs),
        "MITRE ATT&CK mappings": _lines(report.attack),
        "Dependency vulnerabilities": _lines(report.dependencies),
        "Threat correlation results": _lines(report.correlations),
        "Overall risk assessment": report.risk,
        "Recommended remediation": _lines(report.remediation),
        "Evidence integrity verification": report.integrity,
        "Analysis limitations": _lines(report.limitations + report.extra_limitations),
        "Sandbox restoration status": report.restoration,
    }
    body = [f"AEGIS SECURITY REPORT", f"Origin: {report.origin}", ""]
    if report.origin == "synthetic":
        body.append("This is a synthetic demonstration. It is not a live incident.")
        body.append("")
    for heading in HEADINGS[:-1]:
        body.append(f"## {heading}")
        body.append(redact_text(sections[heading]))
        body.append("")
    unsigned = "\n".join(body).strip() + "\n"
    signature = mac_hex(key, unsigned.encode("utf-8"))
    signed = unsigned + f"## {HEADINGS[-1]}\nHMAC-SHA256 {signature}\n"
    return redact_text(signed), signature


def build_html(txt: str) -> str:
    escaped = html.escape(txt)
    return (
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
        "<title>Aegis Security report</title>"
        "<style>body{font-family:ui-monospace,monospace;background:#0b1016;color:#e7eef6;padding:24px;white-space:pre-wrap}</style>"
        "</head><body>"
        f"{escaped}</body></html>"
    )


def build_pdf(txt: str) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4
    y = height - 40
    pdf.setFont("Courier", 8)
    for line in txt.splitlines():
        safe = line.encode("latin-1", errors="replace").decode("latin-1")[:110]
        if y < 40:
            pdf.showPage()
            pdf.setFont("Courier", 8)
            y = height - 40
        pdf.drawString(30, y, safe)
        y -= 11
    pdf.save()
    return buffer.getvalue()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _lines(items: list[str]) -> str:
    if not items:
        return "None recorded."
    return "\n".join(items)

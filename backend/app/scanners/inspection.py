from __future__ import annotations

import math
import zipfile
from pathlib import Path

from app.scanners.base import FindingDraft

VERSION = "1.0.0"
MAX_ARCHIVE_FILES = 200
MAX_ARCHIVE_UNCOMPRESSED = 50 * 1024 * 1024
MAX_RATIO = 100
SAMPLE = 256 * 1024

MAGIC = (
    (b"MZ", "pe", {".exe", ".dll", ".sys", ".scr", ".com"}),
    (b"\x7fELF", "elf", {".elf", ".so", ".out", ""}),
    (b"\x89PNG\r\n\x1a\n", "png", {".png"}),
    (b"\xff\xd8\xff", "jpeg", {".jpg", ".jpeg"}),
    (b"%PDF", "pdf", {".pdf"}),
    (b"PK\x03\x04", "zip", {".zip", ".jar", ".docx", ".xlsx", ".whl"}),
    (b"\x1f\x8b", "gzip", {".gz", ".tgz"}),
)


def scan_path(path: Path) -> tuple[list[FindingDraft], bool]:
    findings: list[FindingDraft] = []
    data = path.read_bytes()[: SAMPLE]
    detected = _magic(data)
    suffix = path.suffix.lower()
    if detected and suffix not in detected[2] and not (detected[1] == "elf" and suffix == ""):
        findings.append(
            FindingDraft(
                scanner_name="sentinel-inspect",
                scanner_version=VERSION,
                rule_id="extension_mismatch",
                category="file_mismatch",
                title="File signature does not match the extension",
                description=f"The leading bytes match {detected[1]}, while the name ends with '{suffix or '(none)'}'. This describes the bytes. It does not by itself mean the file is malicious.",
                severity="medium",
                confidence="confirmed",
                affected_file=path.name,
                evidence=f"signature={detected[1]} extension={suffix or 'none'}",
                impact="A mismatched extension can hide executable or archive content from a casual review.",
                remediation="Inspect the file type before opening it and rename or quarantine it according to policy.",
            )
        )
    entropy = _entropy(data)
    if entropy >= 7.5 and data:
        findings.append(
            FindingDraft(
                scanner_name="sentinel-inspect",
                scanner_version=VERSION,
                rule_id="high_entropy",
                category="entropy",
                title="High Shannon entropy",
                description=(
                    f"Sample entropy is {entropy:.2f} bits/byte. High entropy can mean compression, encryption, or packing. "
                    "It is not a malware verdict."
                ),
                severity="informational",
                confidence="confirmed",
                affected_file=path.name,
                evidence=f"shannon_entropy={entropy:.2f} sample_bytes={len(data)}",
                impact="Compressed and encrypted content is harder to review statically.",
                remediation="Use the declared format and a trusted unpacker in an isolated environment if deeper review is required.",
            )
        )
    if suffix == ".zip" or (detected and detected[1] == "zip"):
        findings.extend(_archive(path))
    return findings, False


def _magic(data: bytes) -> tuple[bytes, str, set[str]] | None:
    for signature, name, extensions in MAGIC:
        if data.startswith(signature):
            return signature, name, extensions
    return None


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


def _archive(path: Path) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        return [
            FindingDraft(
                scanner_name="sentinel-inspect",
                scanner_version=VERSION,
                rule_id="malformed_archive",
                category="archive",
                title="Malformed archive",
                description="The file could not be parsed as a zip archive. It was not extracted.",
                severity="medium",
                confidence="confirmed",
                affected_file=path.name,
                impact="Malformed archives can be used to exercise unsafe parsers.",
                remediation="Do not extract the file on a trusted host.",
            )
        ]
    with archive:
        infos = archive.infolist()
        uncompressed = sum(info.file_size for info in infos)
        compressed = sum(max(info.compress_size, 1) for info in infos)
        if len(infos) > MAX_ARCHIVE_FILES or uncompressed > MAX_ARCHIVE_UNCOMPRESSED or uncompressed / compressed > MAX_RATIO:
            findings.append(
                FindingDraft(
                    scanner_name="sentinel-inspect",
                    scanner_version=VERSION,
                    rule_id="archive_resource_limit",
                    category="archive",
                    title="Archive exceeds a resource limit",
                    description="Declared file count, uncompressed size, or compression ratio exceeded the inspection limits. Nothing was extracted.",
                    severity="high",
                    confidence="confirmed",
                    affected_file=path.name,
                    evidence=f"files={len(infos)} uncompressed={uncompressed}",
                    impact="An archive bomb can exhaust disk or memory if it is extracted without limits.",
                    remediation="Reject the archive or inspect it only inside the isolated analysis VM with the same limits.",
                )
            )
        for info in infos:
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in Path(name).parts or name.startswith("../"):
                findings.append(
                    FindingDraft(
                        scanner_name="sentinel-inspect",
                        scanner_version=VERSION,
                        rule_id="archive_path_traversal",
                        category="archive",
                        title="Archive entry tries to escape its directory",
                        description="An entry name is absolute or contains a parent-directory segment. The archive was not extracted.",
                        severity="high",
                        confidence="confirmed",
                        affected_file=path.name,
                        evidence=name[:180],
                        impact="Extraction could write outside the intended directory.",
                        remediation="Reject the archive.",
                    )
                )
                break
    return findings

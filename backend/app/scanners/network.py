from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from app.scanners.base import FindingDraft

VERSION = "1.0.0"
URL_RE = re.compile(r"\bhttps?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,}", re.I)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:test|example|invalid|localhost|com|net|org|io)\b", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOC_SUFFIXES = (".test", ".example", ".invalid", ".localhost")


def scan_path(path: Path) -> list[FindingDraft]:
    text = path.read_bytes()[: 1_000_000].decode("utf-8", errors="replace")
    findings: list[FindingDraft] = []
    seen: set[str] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        for match in IPV4_RE.finditer(line):
            value = match.group(0)
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            key = f"ip:{value}"
            if key in seen:
                continue
            seen.add(key)
            classification = _ip_class(address)
            findings.append(_indicator("ipv4", value, classification, path.name, number, line))
        for match in URL_RE.finditer(line):
            value = match.group(0).rstrip(").,]")
            key = f"url:{value}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(_indicator("url", value, _host_class(value), path.name, number, line))
        for match in DOMAIN_RE.finditer(line):
            value = match.group(0).lower()
            if any(value in item for item in seen):
                continue
            key = f"domain:{value}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(_indicator("domain", value, _host_class(value), path.name, number, line))
    return findings


def _indicator(kind: str, value: str, classification: str, filename: str, line: int, source: str) -> FindingDraft:
    note = " The value was extracted from file text and was not opened."
    if classification == "documentation":
        note = " This is a reserved documentation address. It was not contacted."
    return FindingDraft(
        scanner_name="sentinel-network",
        scanner_version=VERSION,
        rule_id=f"ioc.{kind}.{classification}",
        category="network_indicator",
        title=f"{kind.upper()} indicator ({classification})",
        description="The value was extracted and classified locally. It was not resolved, contacted, or probed." + note,
        severity="low",
        confidence="confirmed",
        affected_file=filename,
        line_number=line,
        evidence=f"{kind}={value}",
        impact="A network indicator shows a destination or address embedded in the file. Presence is not proof of a connection.",
        remediation="Review the indicator against local intelligence. Do not browse or resolve it from an analysis workstation unless policy allows it.",
        intel_refs=[f"{kind}:{value}"],
    )


def _ip_class(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if address.is_private:
        return "private"
    if address.is_loopback:
        return "loopback"
    if address.is_reserved or address.is_multicast or address.is_unspecified:
        return "reserved"
    if isinstance(address, ipaddress.IPv4Address) and address in ipaddress.ip_network("203.0.113.0/24"):
        return "documentation"
    if isinstance(address, ipaddress.IPv4Address) and address in ipaddress.ip_network("192.0.2.0/24"):
        return "documentation"
    if isinstance(address, ipaddress.IPv4Address) and address in ipaddress.ip_network("198.51.100.0/24"):
        return "documentation"
    return "public"


def _host_class(value: str) -> str:
    lowered = value.lower()
    if any(suffix in lowered for suffix in DOC_SUFFIXES) or "example.com" in lowered or "example.org" in lowered:
        return "documentation"
    return "public"

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from app.scanners.base import FindingDraft

VERSION = "1.1.0"
URL_RE = re.compile(r"\bhttps?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,}", re.I)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:test|example|invalid|localhost|com|net|org|io)\b", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])")
DOC_SUFFIXES = (".test", ".example", ".invalid", ".localhost")

DOCUMENTATION_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
SPECIAL_NETS = (
    (ipaddress.ip_network("0.0.0.0/8"), "unspecified"),
    (ipaddress.ip_network("100.64.0.0/10"), "shared"),
    (ipaddress.ip_network("169.254.0.0/16"), "link_local"),
    (ipaddress.ip_network("192.0.0.0/24"), "special"),
    (ipaddress.ip_network("192.88.99.0/24"), "special"),
    (ipaddress.ip_network("198.18.0.0/15"), "benchmark"),
    (ipaddress.ip_network("255.255.255.255/32"), "broadcast"),
    (ipaddress.ip_network("240.0.0.0/4"), "reserved"),
    (ipaddress.ip_network("64:ff9b::/96"), "special"),
    (ipaddress.ip_network("100::/64"), "reserved"),
    (ipaddress.ip_network("2001:10::/28"), "special"),
    (ipaddress.ip_network("fe80::/10"), "link_local"),
    (ipaddress.ip_network("ff00::/8"), "multicast"),
)
PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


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
            findings.append(_indicator("ipv4", value, classify_ip(address), path.name, number, line))
        for match in IPV6_RE.finditer(line):
            value = match.group(0)
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            if address.version != 6:
                continue
            key = f"ip6:{value.lower()}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(_indicator("ipv6", value, classify_ip(address), path.name, number, line))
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


def classify_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if address.is_unspecified:
        return "unspecified"
    if address.is_loopback:
        return "loopback"
    if address.is_multicast:
        return "multicast"
    if address.is_link_local:
        return "link_local"
    for network in DOCUMENTATION_NETS:
        if address in network:
            return "documentation"
    for network, label in SPECIAL_NETS:
        if address in network:
            return label
    for network in PRIVATE_NETS:
        if address in network:
            return "private"
    if address.is_reserved:
        return "reserved"
    return "public"


def _indicator(kind: str, value: str, classification: str, filename: str, line: int, source: str) -> FindingDraft:
    note = " The value was extracted from file text and was not opened."
    if classification == "documentation":
        note = " This is a reserved documentation address. It was not contacted."
    elif classification in {"special", "benchmark", "shared", "reserved", "unspecified", "broadcast"}:
        note = " This is a special-purpose address. It was not contacted."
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


def _host_class(value: str) -> str:
    lowered = value.lower()
    if any(suffix in lowered for suffix in DOC_SUFFIXES) or "example.com" in lowered or "example.org" in lowered:
        return "documentation"
    return "public"

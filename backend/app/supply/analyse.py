from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ElementTree
from pathlib import Path

from app.core.config import ROOT

ADVISORIES = ROOT / "security" / "rules" / "advisories.json"
MAX_MANIFEST_BYTES = 1_000_000


def load_advisories() -> dict:
    return json.loads(ADVISORIES.read_text(encoding="utf-8"))


def scan_project(path: Path) -> dict:
    if not path.exists() or not path.is_dir():
        raise ValueError("Project directory does not exist")
    components: list[dict] = []
    notes: list[str] = []
    readers = (
        _python_requirements,
        _python_project,
        _npm,
        _go,
        _csproj,
        _pom,
    )
    for reader in readers:
        found, note = reader(path)
        components.extend(found)
        if note:
            notes.append(note)
    advisories = load_advisories()
    vulnerabilities = []
    covered = 0
    for component in components:
        match = _match(component, advisories["advisories"])
        if match:
            covered += 1
            vulnerabilities.append(match | {"name": component["name"], "version": component["version"]})
    return {
        "project": str(path),
        "components": components,
        "vulnerabilities": vulnerabilities,
        "coverage": {
            "packages": len(components),
            "matched_advisories": covered,
            "dataset_generated": advisories.get("generated"),
            "note": advisories.get("coverage"),
            "reduced": True,
        },
        "notes": notes,
        "sbom": cyclonedx(components),
    }


def cyclonedx(components: list[dict]) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"name": "sentinel-scan", "type": "application"}},
        "components": [
            {
                "type": "library",
                "name": item["name"],
                "version": item["version"],
                "purl": item["purl"],
                "properties": [{"name": "sentinel:manifest", "value": item["manifest"]}],
            }
            for item in components
        ],
    }


def _match(component: dict, advisories: list[dict]) -> dict | None:
    for advisory in advisories:
        if advisory["name"] == component["name"] and advisory["ecosystem"] == component["ecosystem"] and advisory["affected"] == component["version"]:
            return {
                "vuln_id": advisory["vuln_id"],
                "severity": advisory["severity"],
                "fixed_version": advisory["fixed_version"],
                "source": "sentinel-local-advisory-snapshot",
                "source_timestamp": "2026-01-15T00:00:00Z",
                "synthetic": advisory["synthetic"],
                "remediation": advisory["remediation"],
            }
    return None


def _read(path: Path) -> str | None:
    if not path.is_file() or path.stat().st_size > MAX_MANIFEST_BYTES:
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def _python_requirements(root: Path) -> tuple[list[dict], str | None]:
    text = _read(root / "requirements.txt")
    if text is None:
        return [], None
    items = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "==" not in line:
            continue
        name, version = line.split("==", 1)
        name = name.strip()
        version = version.split(";")[0].strip()
        items.append(_component(name, version, "pypi", f"pkg:pypi/{name}@{version}", "requirements.txt"))
    return items, None


def _python_project(root: Path) -> tuple[list[dict], str | None]:
    text = _read(root / "pyproject.toml")
    if text is None:
        return [], None
    items = []
    for name, version in re.findall(r"([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9*_.+-]+)", text):
        items.append(_component(name, version, "pypi", f"pkg:pypi/{name}@{version}", "pyproject.toml"))
    return items, None


def _npm(root: Path) -> tuple[list[dict], str | None]:
    package = root / "package.json"
    text = _read(package)
    if text is None:
        return [], None
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return [], "package.json could not be parsed"
    lock_present = (root / "package-lock.json").is_file()
    items = []
    for section in ("dependencies", "devDependencies"):
        for name, version in (document.get(section) or {}).items():
            clean = str(version).lstrip("^~")
            items.append(_component(name, clean, "npm", f"pkg:npm/{name}@{clean}", "package.json"))
    note = None if lock_present else "npm lockfile is missing; versions are the declared ranges, not an installed resolution"
    return items, note


def _go(root: Path) -> tuple[list[dict], str | None]:
    text = _read(root / "go.mod")
    if text is None:
        return [], None
    items = []
    for name, version in re.findall(r"^\s*([A-Za-z0-9_./-]+)\s+v([0-9][^\s]*)", text, re.M):
        items.append(_component(name, "v" + version, "golang", f"pkg:golang/{name}@v{version}", "go.mod"))
    return items, None


def _csproj(root: Path) -> tuple[list[dict], str | None]:
    items = []
    for manifest in root.glob("*.csproj"):
        text = _read(manifest)
        if not text:
            continue
        try:
            tree = ElementTree.fromstring(text)
        except ElementTree.ParseError:
            return items, f"{manifest.name} could not be parsed"
        for node in tree.iter():
            if node.tag.endswith("PackageReference"):
                name = node.attrib.get("Include", "")
                version = node.attrib.get("Version", "")
                if name:
                    items.append(_component(name, version, "nuget", f"pkg:nuget/{name}@{version}", manifest.name))
    return items, None


def _pom(root: Path) -> tuple[list[dict], str | None]:
    text = _read(root / "pom.xml")
    if text is None:
        return [], None
    try:
        tree = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return [], "pom.xml could not be parsed"
    items = []
    for node in tree.iter():
        if not node.tag.endswith("dependency"):
            continue
        values = {child.tag.split("}")[-1]: (child.text or "").strip() for child in list(node)}
        name = values.get("artifactId", "")
        version = values.get("version", "")
        if name and version and not version.startswith("${"):
            items.append(_component(name, version, "maven", f"pkg:maven/{values.get('groupId', '')}/{name}@{version}", "pom.xml"))
    return items, None


def _component(name: str, version: str, ecosystem: str, purl: str, manifest: str) -> dict:
    return {"name": name[:200], "version": version[:80], "ecosystem": ecosystem, "purl": purl[:300], "manifest": manifest}

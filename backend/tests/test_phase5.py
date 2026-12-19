from __future__ import annotations

import json
from pathlib import Path

from app.correlation.engine import correlate
from app.core.synthetic_mode import demo_fixture_bytes
from app.sandbox.guest_dynamic import load_guest_dynamic
from app.scanners.external import GUEST_GITLEAKS, gitleaks_binary, gitleaks_scan_args
from app.sandbox.manager import validate_export
from app.scanners.base import FindingDraft
from app.services.platform import _coverage_from_export
from app.verdict.engine import assess_malware_verdict


COMPLETE = [
    {"name": "sentinel-secrets", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-static", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-inspect", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-network", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "yara", "status": "completed", "available": True, "executed": True, "detection": True, "finding_count": 1},
    {"name": "clamscan", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-dynamic", "status": "completed", "available": True, "executed": True, "detection": True, "finding_count": 1},
]


def test_windows_host_refuses_to_execute_fixtures(tmp_path: Path):
    module = load_guest_dynamic()
    sample = tmp_path / "demo-fixture.py"
    sample.write_bytes(demo_fixture_bytes())
    record, scanner, findings = module.analyse_dynamic(sample, sample.read_bytes(), "demo-fixture.py")
    assert record["host_execution"] is False
    assert record["executed"] is False
    assert scanner["status"] == "skipped"
    assert findings == []
    assert "Linux analysis VM" in record["reason"] or "approved harmless" in record["reason"]


def test_unapproved_bytes_are_not_executed(tmp_path: Path):
    module = load_guest_dynamic()
    sample = tmp_path / "unknown.py"
    sample.write_bytes(b"print('not-approved')\n")
    record, scanner, _findings = module.analyse_dynamic(sample, sample.read_bytes(), "unknown.py")
    assert record["executed"] is False
    assert record["host_execution"] is False
    assert scanner["status"] == "skipped"


def test_export_accepts_guest_behaviour_record():
    digest = "a" * 64
    payload = json.dumps(
        {
            "evidence_sha256": digest,
            "findings": [],
            "errors": [],
            "scanners": [
                {
                    "name": "sentinel-dynamic",
                    "version": "1.0.0",
                    "available": True,
                    "executed": True,
                    "status": "completed",
                    "detection": False,
                    "finding_count": 0,
                    "duration_ms": 12,
                    "error": None,
                }
            ],
            "behaviour": {
                "executed": True,
                "skipped": False,
                "reason": "Approved fixture executed in the analysis VM.",
                "interpreter": "/usr/bin/python3",
                "exit_code": 0,
                "timed_out": False,
                "duration_ms": 12,
                "stdout": "",
                "stderr": "",
                "files_created": [],
                "child_processes": [],
                "network_sockets": 0,
                "workdir_removed": True,
                "host_execution": False,
                "approved_hash": True,
                "reliability": ["The Windows host did not execute the sample."],
                "sha256": digest,
                "filename": "demo-fixture.py",
            },
        }
    ).encode()
    document = validate_export(payload)
    assert document.behaviour is not None
    assert document.behaviour.host_execution is False
    assert document.behaviour.exit_code == 0


def test_missing_dynamic_coverage_is_incomplete():
    scanners = [row for row in COMPLETE if row["name"] != "sentinel-dynamic"]
    status, _detail = _coverage_from_export(scanners)
    assert status == "incomplete"
    verdict, detail = assess_malware_verdict([], scanners, status, True)
    assert verdict == "inconclusive"
    assert "sentinel-dynamic" in detail


def test_static_strings_correlate_with_quiet_dynamic_run():
    findings = [
        FindingDraft("sentinel-static", "1", "EXEC-001", "suspicious_indicator", "Command execution string", "static", "medium", "potential", "demo-fixture.py", reference_id="FND-1"),
        FindingDraft("sentinel-dynamic", "1", "DYN-QUIET", "behaviour", "Dynamic run finished without observed side effects", "quiet", "informational", "confirmed", "demo-fixture.py", reference_id="FND-2"),
    ]
    hits = correlate(findings)
    assert any(hit.rule_id == "BEHAV-STATIC-001" for hit in hits)


def test_gitleaks_lookup_does_not_require_host_path(monkeypatch):
    monkeypatch.setattr("app.scanners.external.shutil.which", lambda _name: None)
    monkeypatch.setattr("app.scanners.external.GUEST_GITLEAKS", Path("/opt/sentinel/bin/gitleaks"))
    assert GUEST_GITLEAKS.as_posix() == "/opt/sentinel/bin/gitleaks"
    assert gitleaks_binary() in {None, "/opt/sentinel/bin/gitleaks"}


def test_gitleaks_scan_uses_dir_and_redacts(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("app.scanners.external.GUEST_GITLEAKS_CONFIG", tmp_path / "missing.toml")
    args = gitleaks_scan_args("/opt/sentinel/bin/gitleaks", tmp_path / "demo-fixture.py", tmp_path / "report.json")
    assert args[1] == "dir"
    assert "--redact=100" in args
    assert "--report-format" in args
    assert "detect" not in args
    assert args[-1].endswith("demo-fixture.py")


def test_skipped_dynamic_is_inconclusive():
    scanners = [{**row, "status": "skipped", "executed": False} if row["name"] == "sentinel-dynamic" else row for row in COMPLETE]
    verdict, detail = assess_malware_verdict([], scanners, "incomplete", True)
    assert verdict == "inconclusive"
    assert "sentinel-dynamic" in detail

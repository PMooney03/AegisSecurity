import io
import zipfile
from pathlib import Path

import pytest

from app.core.redact import redact_text
from app.integrity.engine import Observation, diff_observations, hash_file, path_is_inside
from app.reporting.report import build_html
from app.risk.engine import assess
from app.sandbox.manager import evaluate_machine_info, parse_machinereadable, validate_export


def test_hash_changes_when_content_changes(tmp_path: Path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"alpha")
    first, _ = hash_file(target)
    same, _ = hash_file(target)
    target.write_bytes(b"beta")
    second, _ = hash_file(target)
    assert first == same
    assert first != second


def test_added_modified_deleted_and_rename(tmp_path: Path):
    previous = [
        Observation("keep.txt", "a" * 64, 1, None, None, "txt", 0o644, "regular"),
        Observation("old.txt", "b" * 64, 1, None, None, "txt", 0o644, "regular"),
        Observation("move.txt", "c" * 64, 1, None, None, "txt", 0o644, "regular"),
    ]
    current = [
        Observation("keep.txt", "a" * 64, 1, None, None, "txt", 0o644, "regular"),
        Observation("old.txt", "d" * 64, 1, None, None, "txt", 0o644, "regular"),
        Observation("fresh.txt", "e" * 64, 1, None, None, "txt", 0o644, "regular"),
        Observation("move.py", "c" * 64, 1, None, None, "py", 0o644, "regular"),
    ]
    kinds = {item.kind for item in diff_observations(previous, current)}
    assert {"modified", "added", "extension_change"} <= kinds
    assert "deleted" not in kinds


def test_unreadable_is_not_deletion():
    previous = [Observation("locked.txt", "a" * 64, 1, None, None, "txt", 0o644, "regular")]
    current = [Observation("locked.txt", None, None, None, None, "txt", None, "unreadable", "access denied")]
    changes = diff_observations(previous, current)
    assert [item.kind for item in changes] == ["unreadable"]


def test_ambiguous_rename():
    previous = [
        Observation("one.txt", "a" * 64, 1, None, None, "txt", 0o644, "regular"),
        Observation("two.txt", "a" * 64, 1, None, None, "txt", 0o644, "regular"),
    ]
    current = [Observation("three.txt", "a" * 64, 1, None, None, "txt", 0o644, "regular")]
    change = next(item for item in diff_observations(previous, current) if item.kind == "possible_rename")
    assert change.detail["ambiguous"] is True


def test_path_escape(tmp_path: Path):
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    assert path_is_inside(root, root / "child.txt")
    assert not path_is_inside(root, outside / "child.txt")


def test_secret_redaction():
    raw = 'TOKEN = "AKIAFAKEFAKEFAKEFAKE"'
    redacted = redact_text(raw)
    assert "AKIAFAKEFAKEFAKEFAKE" not in redacted
    assert "REDACTED" in redacted


def test_absence_of_findings_is_not_safety():
    result = assess([], [], 0, "complete")
    assert result.score == 0
    assert "not proof" in result.explanation


def test_html_report_escapes_markup():
    rendered = build_html("<script>alert(1)</script>")
    assert "<script>" not in rendered
    assert "&lt;script&gt;" in rendered


def test_archive_path_traversal(tmp_path: Path):
    from app.scanners.inspection import scan_path

    archive = tmp_path / "bomb.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("../escape.txt", "nope")
    findings = scan_path(archive)[0]
    assert any(item.rule_id == "archive_path_traversal" for item in findings)


def test_archive_resource_limit(tmp_path: Path):
    from app.scanners.inspection import scan_path

    archive = tmp_path / "large.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        for index in range(201):
            handle.writestr(f"item-{index}.txt", "x")
    findings = scan_path(archive)[0]
    assert any(item.rule_id == "archive_resource_limit" for item in findings)


def test_evidence_disc_builds_for_a_small_file(tmp_path: Path):
    from app.sandbox.manager import SandboxManager

    payload = SandboxManager("sentinel-analysis", tmp_path).build_iso("demo-fixture.py", b"TOKEN = 'AKIAFAKEFAKEFAKEFAKE'\n")
    assert payload.startswith(b"\x00" * 32768) or b"CD001" in payload[:32768]
    assert b"EVIDENCE.BIN" in payload
    assert b"META.TXT" in payload


def test_malformed_export_is_rejected():
    payload = b'{"evidence_sha256":"%s","findings":[],"errors":[],"extra":true}' % (b"a" * 64)
    with pytest.raises(ValueError):
        validate_export(payload)


def test_sandbox_preflight_parser_does_not_pass_an_open_nic():
    text = '\n'.join(
        [
            'name="sentinel-analysis"',
            'SnapshotName="clean"',
            'SnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"',
            'CurrentSnapshotName="clean"',
            'CurrentSnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"',
            'VMState="poweroff"',
            '"SATA Controller-1-0"="none"',
            'nic1="nat"',
            'clipboard="disabled"',
            'draganddrop="disabled"',
            'usb="off"',
        ]
    )
    controls = {
        item.name: item.status
        for item in evaluate_machine_info(
            parse_machinereadable(text),
            "sentinel-analysis",
            True,
            "3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45",
            False,
        )
    }
    assert controls["Network isolation"] == "fail"
    assert controls["Clean snapshot"] == "pass"


def test_isolated_machine_info_passes():
    text = '\n'.join(
        [
            'name="sentinel-analysis"',
            'SnapshotName="clean"',
            'SnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"',
            'CurrentSnapshotName="clean"',
            'CurrentSnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"',
            'VMState="poweroff"',
            '"SATA Controller-0-0"="C:\\\\vms\\\\sentinel-analysis.vmdk"',
            '"SATA Controller-1-0"="none"',
            'nic1="none"',
            'clipboard="disabled"',
            'draganddrop="disabled"',
            'usb="off"',
        ]
    )
    controls = evaluate_machine_info(
        parse_machinereadable(text),
        "sentinel-analysis",
        True,
        "3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45",
        False,
    )
    assert all(item.status == "pass" for item in controls)


def test_snapshot_file_without_matching_uuid_fails_closed():
    text = '\n'.join(
        [
            'name="sentinel-analysis"',
            'SnapshotName="clean"',
            'CurrentSnapshotName="clean"',
            'CurrentSnapshotUUID="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"',
            'VMState="poweroff"',
            '"SATA Controller-1-0"="none"',
            'nic1="none"',
            'clipboard="disabled"',
            'draganddrop="disabled"',
            'usb="off"',
        ]
    )
    controls = {
        item.name: item.status
        for item in evaluate_machine_info(parse_machinereadable(text), "sentinel-analysis", True, None, False)
    }
    assert controls["Snapshot identity recorded"] == "fail"


def test_modified_clean_snapshot_state_fails_closed():
    text = '\n'.join(
        [
            'name="sentinel-analysis"',
            'SnapshotName="clean"',
            'CurrentSnapshotName="clean"',
            'CurrentSnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"',
            'VMState="poweroff"',
            '"SATA Controller-1-0"="none"',
            'nic1="none"',
            'clipboard="disabled"',
            'draganddrop="disabled"',
            'usb="off"',
        ]
    )
    controls = {
        item.name: item.status
        for item in evaluate_machine_info(
            parse_machinereadable(text),
            "sentinel-analysis",
            True,
            "3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45",
            True,
        )
    }
    assert controls["Clean snapshot current state"] == "fail"


def test_yara_string_offset_is_not_a_finding():
    from app.scanners.external import findings_from_yara_output

    stdout = "\n".join(
        [
            "Sentinel_Canary_Suspicious demo-fixture.py",
            "0x117:$canary: SENTINEL_CANARY_SUSPICIOUS",
            "Other_Rule sample.bin",
            "0x10:$a: payload",
            "",
        ]
    )
    findings = findings_from_yara_output(stdout, "demo-fixture.py", "4.5.0")
    assert [item.rule_id for item in findings] == ["Sentinel_Canary_Suspicious", "Other_Rule"]
    assert findings[0].severity == "low"
    assert findings[1].severity == "high"
    assert all(not item.rule_id.startswith("0x") for item in findings)


def test_zip_round_trip_unused():
    assert io.BytesIO(b"ok").read() == b"ok"

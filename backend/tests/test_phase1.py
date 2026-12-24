from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.synthetic_mode import (
    REJECT_SAMPLE,
    approved_sample_hashes,
    demo_fixture_bytes,
    is_approved_sample,
    labelled_fixture_bytes,
)
from app.sandbox.manager import SandboxManager, current_state_modified, recorded_snapshot_identity
from app.scanners.registry import scan_file
from app.services.platform import _cleanup_transfer_media


def _export_payload() -> str:
    return json.dumps(
        {
            "evidence_sha256": "a" * 64,
            "findings": [],
            "errors": [],
            "scanners": [
                {
                    "name": "clamscan",
                    "version": "1.5.4",
                    "available": True,
                    "executed": True,
                    "status": "completed",
                    "detection": False,
                    "finding_count": 0,
                    "duration_ms": 1,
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
                "duration_ms": 1,
                "stdout": "",
                "stderr": "",
                "files_created": [],
                "child_processes": [],
                "network_sockets": 0,
                "workdir_removed": True,
                "host_execution": False,
                "approved_hash": True,
                "reliability": ["The Windows host did not execute the sample."],
                "sha256": "a" * 64,
                "filename": "demo-fixture.py",
            },
        }
    )


def test_approved_fixture_hashes_include_labelled_and_demo():
    hashes = approved_sample_hashes()
    assert hashes
    assert is_approved_sample(labelled_fixture_bytes())
    assert is_approved_sample(demo_fixture_bytes())
    from app.core.synthetic_mode import fixture_bytes

    assert is_approved_sample(fixture_bytes("quiet-negative.py"))
    assert is_approved_sample(fixture_bytes("gitleaks-canary.py"))
    assert is_approved_sample(fixture_bytes("inspect-mismatch.txt"))
    assert not is_approved_sample(b"unknown external sample")


def test_recorded_snapshot_identity_requires_uuid(tmp_path: Path):
    folder = tmp_path / "sandbox"
    folder.mkdir()
    missing = recorded_snapshot_identity(tmp_path)
    assert missing[0] is False
    (folder / "clean-snapshot.json").write_text(json.dumps({"listing": 'SnapshotName="clean"\n'}), encoding="utf-8")
    present, uuid, detail = recorded_snapshot_identity(tmp_path)
    assert present is True
    assert uuid is None
    assert "UUID" in detail
    (folder / "clean-snapshot.json").write_text(
        json.dumps({"listing": 'SnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"\n'}),
        encoding="utf-8",
    )
    present, uuid, _detail = recorded_snapshot_identity(tmp_path)
    assert present is True
    assert uuid == "3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"


def test_current_state_modified_reads_vbox_machine_tag(tmp_path: Path):
    cfg = tmp_path / "AegisSecurity.vbox"
    cfg.write_text('<Machine name="AegisSecurity" currentSnapshot="{abc}" currentStateModified="false">\n', encoding="utf-8")
    assert current_state_modified(str(cfg)) is False
    cfg.write_text('<Machine name="AegisSecurity" currentSnapshot="{abc}">\n', encoding="utf-8")
    assert current_state_modified(str(cfg)) is True
    assert current_state_modified(None) is None


def test_guest_copy_waits_for_additions_and_service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.sandbox.manager.time.sleep", lambda _seconds: None)
    calls: list[list[str]] = []
    ready_after = {"count": 0}

    def runner(args: list[str]) -> tuple[int, str, str]:
        calls.append(args)
        command = args[1] if len(args) > 1 else ""
        if command == "showvminfo":
            listing = "\n".join(
                [
                    'name="AegisSecurity"',
                    'SnapshotName="clean"',
                    'CurrentSnapshotName="clean"',
                    'CurrentSnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"',
                    'SnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"',
                    'VMState="poweroff"',
                    '"SATA Controller-0-0"="C:\\\\vms\\\\AegisSecurity.vmdk"',
                    '"SATA Controller-1-0"="none"',
                    'nic1="none"',
                    'clipboard="disabled"',
                    'draganddrop="disabled"',
                    'usb="off"',
                    'storagecontrollername1="SATA Controller"',
                    f'CfgFile="{tmp_path / "vm.vbox"}"',
                ]
            )
            return 0, listing, ""
        if command == "guestproperty":
            ready_after["count"] += 1
            if ready_after["count"] < 3:
                return 0, "No value set!", ""
            if args[-1].endswith("Version"):
                return 0, "Value: 7.2.4", ""
            return 0, "Value: Linux", ""
        if command == "guestcontrol" and "run" in args:
            if "/opt/sentinel/bin/gitleaks" in args and "version" in args:
                return 0, "8.30.1", ""
            return 0, "", ""
        if command == "guestcontrol" and "copyto" in args:
            return 0, "", ""
        if command == "guestcontrol" and "copyfrom" in args:
            dest = Path(args[-1])
            dest.write_text(_export_payload(), encoding="utf-8")
            return 0, "", ""
        return 0, "", ""

    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    (sandbox / "guest.pass").write_text("unused", encoding="utf-8")
    (sandbox / "clean-snapshot.json").write_text(
        json.dumps({"listing": 'SnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"\n'}),
        encoding="utf-8",
    )
    (tmp_path / "vm.vbox").write_text(
        '<Machine name="AegisSecurity" currentSnapshot="{3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45}" currentStateModified="false">\n',
        encoding="utf-8",
    )
    iso = tmp_path / "INV-TEST.iso"
    iso.write_bytes(b"iso")
    manager = SandboxManager("AegisSecurity", tmp_path, runner=runner)
    ok, detail, payload = manager.analyse(iso, "a" * 64)
    assert ok is True, detail
    assert payload is not None
    property_indexes = [index for index, args in enumerate(calls) if len(args) > 1 and args[1] == "guestproperty"]
    copy_indexes = [index for index, args in enumerate(calls) if len(args) > 1 and args[1] == "guestcontrol"]
    assert property_indexes
    assert copy_indexes
    assert property_indexes[0] < copy_indexes[0]


def test_analyse_retries_when_first_boot_never_becomes_ready(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.sandbox.manager.time.sleep", lambda _seconds: None)
    starts = {"count": 0}

    def runner(args: list[str]) -> tuple[int, str, str]:
        command = args[1] if len(args) > 1 else ""
        if command == "showvminfo":
            listing = "\n".join(
                [
                    'name="AegisSecurity"',
                    'SnapshotName="clean"',
                    'CurrentSnapshotName="clean"',
                    'CurrentSnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"',
                    'VMState="poweroff"',
                    '"SATA Controller-0-0"="C:\\\\vms\\\\AegisSecurity.vmdk"',
                    '"SATA Controller-1-0"="none"',
                    'nic1="none"',
                    'clipboard="disabled"',
                    'draganddrop="disabled"',
                    'usb="off"',
                    'storagecontrollername1="SATA Controller"',
                    f'CfgFile="{tmp_path / "vm.vbox"}"',
                ]
            )
            return 0, listing, ""
        if command == "startvm":
            starts["count"] += 1
            return 0, "", ""
        if command == "guestproperty":
            if starts["count"] < 2:
                return 0, "No value set!", ""
            if args[-1].endswith("Version"):
                return 0, "Value: 7.2.4", ""
            return 0, "Value: Linux", ""
        if command == "guestcontrol" and "run" in args:
            if "/opt/sentinel/bin/gitleaks" in args and "version" in args:
                return 0, "8.30.1", ""
            return 0, "", ""
        if command == "guestcontrol" and "copyto" in args:
            return 0, "", ""
        if command == "guestcontrol" and "copyfrom" in args:
            dest = Path(args[-1])
            dest.write_text(_export_payload(), encoding="utf-8")
            return 0, "", ""
        return 0, "", ""

    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    (sandbox / "guest.pass").write_text("unused", encoding="utf-8")
    (sandbox / "clean-snapshot.json").write_text(
        json.dumps({"listing": 'SnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"\n'}),
        encoding="utf-8",
    )
    (tmp_path / "vm.vbox").write_text(
        '<Machine name="AegisSecurity" currentSnapshot="{3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45}" currentStateModified="false">\n',
        encoding="utf-8",
    )
    iso = tmp_path / "INV-TEST.iso"
    iso.write_bytes(b"iso")
    manager = SandboxManager("AegisSecurity", tmp_path, runner=runner)
    manager.wait_for_guest = lambda timeout=180: (  # type: ignore[method-assign]
        (True, "ready") if starts["count"] >= 2 else (False, "Guest Additions and the guest service did not become ready")
    )
    ok, detail, payload = manager.analyse(iso, "a" * 64)
    assert starts["count"] == 2
    assert ok is True, detail
    assert payload is not None


def test_cleanup_removes_transfer_iso_and_export(tmp_path: Path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    iso = inbox / "INV-TEST.iso"
    iso.write_bytes(b"iso")
    folder = inbox / "INV-TEST"
    folder.mkdir()
    (folder / "findings.json").write_text("{}", encoding="utf-8")
    _cleanup_transfer_media(iso)
    assert not iso.exists()
    assert not folder.exists()


def test_builtin_scanners_run_on_demo_fixture(tmp_path: Path):
    target = tmp_path / "demo-fixture.py"
    target.write_bytes(demo_fixture_bytes())
    executions = scan_file(target, b"test-fingerprint", include_external=True)
    names = {item.name: item.status for item in executions}
    assert names["sentinel-secrets"] == "completed"
    assert names["sentinel-static"] == "completed"
    assert names["sentinel-inspect"] == "completed"
    assert names["sentinel-network"] == "completed"
    findings = [finding for item in executions for finding in item.findings]
    assert findings
    rendered = " ".join(item.evidence for item in findings)
    assert "AKIAFAKEFAKEFAKEFAKE" not in rendered


def test_unknown_bytes_are_not_treated_as_approved():
    assert REJECT_SAMPLE
    assert not is_approved_sample(labelled_fixture_bytes() + b"\n# extra")

from __future__ import annotations

import io
import json
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.core.config import ROOT
from app.core.redact import redact_text


class ExportFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scanner_name: str = Field(max_length=64)
    scanner_version: str = Field(max_length=80)
    rule_id: str = Field(max_length=128)
    category: str = Field(max_length=64)
    title: str = Field(max_length=240)
    description: str = Field(max_length=4000)
    severity: Literal["informational", "low", "medium", "high", "critical"]
    confidence: Literal["hypothesis", "potential", "confirmed"]
    affected_file: str = Field(max_length=255)
    line_number: int | None = None
    evidence: str = Field(default="", max_length=500)
    impact: str = Field(default="", max_length=1000)
    remediation: str = Field(default="", max_length=1000)
    intel_refs: list[str] = Field(default_factory=list, max_length=20)


class ExportScanner(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(max_length=64)
    version: str = Field(max_length=80)
    available: bool
    executed: bool
    status: Literal["completed", "unavailable", "skipped", "timed_out", "failed"]
    detection: bool
    finding_count: int = Field(ge=0, le=500)
    duration_ms: int = Field(ge=0, le=3_600_000)
    error: str | None = Field(default=None, max_length=400)


class ExportBehaviour(BaseModel):
    model_config = ConfigDict(extra="forbid")
    executed: bool
    skipped: bool
    reason: str = Field(max_length=400)
    interpreter: str = Field(default="", max_length=180)
    exit_code: int | None = None
    timed_out: bool = False
    duration_ms: int = Field(default=0, ge=0, le=3_600_000)
    stdout: str = Field(default="", max_length=2000)
    stderr: str = Field(default="", max_length=2000)
    files_created: list[str] = Field(default_factory=list, max_length=20)
    child_processes: list[str] = Field(default_factory=list, max_length=20)
    network_sockets: int = Field(default=0, ge=0, le=10_000)
    workdir_removed: bool = True
    host_execution: bool = False
    approved_hash: bool = False
    reliability: list[str] = Field(default_factory=list, max_length=12)
    sha256: str = Field(default="", max_length=64)
    filename: str = Field(default="", max_length=180)


class ExportDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    findings: list[ExportFinding] = Field(default_factory=list, max_length=500)
    errors: list[str] = Field(default_factory=list, max_length=50)
    scanners: list[ExportScanner] = Field(default_factory=list, max_length=32)
    behaviour: ExportBehaviour | None = None


@dataclass
class ControlResult:
    name: str
    status: str
    detail: str
    mandatory: bool = True

    def as_dict(self) -> dict:
        return {"name": self.name, "status": self.status, "detail": self.detail, "mandatory": self.mandatory}


@dataclass
class PreflightReport:
    available: bool
    passed: bool
    controls: list[ControlResult] = field(default_factory=list)
    checked_at: str = ""

    def as_dict(self) -> dict:
        return {
            "available": self.available,
            "passed": self.passed,
            "checked_at": self.checked_at,
            "controls": [item.as_dict() for item in self.controls],
        }


EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
PROTECTED_HISTORICAL_TRANSFER = frozenset({"INV-0009", "INV-0011", "INV-0012", "INV-0013"})


def parse_machinereadable(text: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        data[key.strip().strip('"')] = value.strip().strip('"')
    return data


def recorded_snapshot_identity(data_dir: Path) -> tuple[bool, str | None, str]:
    path = data_dir / "sandbox" / "clean-snapshot.json"
    if not path.exists():
        return False, None, "Run the isolate script and record the snapshot UUID"
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return False, None, "The recorded snapshot file could not be read"
    listing = document.get("listing") if isinstance(document, dict) else None
    parsed = parse_machinereadable(listing) if isinstance(listing, str) else {}
    uuid = None
    if isinstance(document, dict):
        uuid = document.get("uuid") or parsed.get("CurrentSnapshotUUID") or parsed.get("SnapshotUUID")
    if not uuid:
        return True, None, "The snapshot file exists but does not contain a snapshot UUID"
    return True, str(uuid).strip("{}").lower(), "A clean snapshot UUID has been recorded"


def current_state_modified(cfg_file: str | None) -> bool | None:
    if not cfg_file:
        return None
    path = Path(cfg_file)
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    head = text.split("<Snapshot", 1)[0]
    if 'currentStateModified="false"' in head:
        return False
    if 'currentStateModified="true"' in head:
        return True
    if "currentSnapshot=" in head:
        return True
    return None


def evaluate_machine_info(
    info: dict[str, str],
    vm_name: str,
    snapshot_recorded: bool,
    recorded_uuid: str | None = None,
    current_state_is_modified: bool | None = None,
) -> list[ControlResult]:
    controls: list[ControlResult] = []
    present = info.get("name", "") == vm_name or bool(info.get("name"))
    controls.append(ControlResult("Virtual machine present", "pass" if info.get("name") else "fail", info.get("name") or "VM was not found"))
    snapshot_names = [value for key, value in info.items() if key.startswith("SnapshotName")]
    current = info.get("CurrentSnapshotName", "")
    clean = current == "clean"
    controls.append(
        ControlResult(
            "Clean snapshot",
            "pass" if clean else "fail",
            current or ", ".join(snapshot_names) or "No snapshot named clean",
        )
    )
    vm_state = (info.get("VMState") or "").lower()
    controls.append(
        ControlResult(
            "Analysis VM powered off",
            "pass" if vm_state == "poweroff" else "fail",
            vm_state or "VM state was not reported",
        )
    )
    attached = _attached_media(info)
    controls.append(
        ControlResult(
            "No evidence medium attached",
            "pass" if not attached else "fail",
            "None" if not attached else ", ".join(attached),
        )
    )
    live_uuid = (info.get("CurrentSnapshotUUID") or info.get("SnapshotUUID") or "").strip("{}").lower()
    recorded = (recorded_uuid or "").strip("{}").lower()
    identity_ok = bool(snapshot_recorded and recorded and live_uuid and recorded == live_uuid)
    if not snapshot_recorded:
        identity_detail = "Run the isolate script and record the snapshot UUID"
    elif not recorded:
        identity_detail = "The snapshot file exists but does not contain a snapshot UUID"
    elif not live_uuid:
        identity_detail = "The live VM did not report a current snapshot UUID"
    elif recorded != live_uuid:
        identity_detail = "Recorded snapshot UUID does not match the live clean snapshot"
    else:
        identity_detail = "Recorded snapshot UUID matches the live clean snapshot"
    controls.append(ControlResult("Snapshot identity recorded", "pass" if identity_ok else "fail", identity_detail))
    if current_state_is_modified is False:
        state_status, state_detail = "pass", "Current VM state matches the clean snapshot"
    elif current_state_is_modified is True:
        state_status, state_detail = "fail", "Current VM state differs from the clean snapshot"
    else:
        state_status, state_detail = "fail", "Current snapshot state could not be verified"
    controls.append(ControlResult("Clean snapshot current state", state_status, state_detail))
    nic_values = [info.get(f"nic{index}", "none") for index in range(1, 9) if f"nic{index}" in info or index <= 4]
    nic_bad = [value for value in nic_values if value and value != "none"]
    controls.append(
        ControlResult(
            "Network isolation",
            "pass" if not nic_bad else "fail",
            "No adapters" if not nic_bad else "Connected adapters: " + ", ".join(nic_bad),
        )
    )
    shares = [value for key, value in info.items() if key.startswith("SharedFolderName") and value]
    controls.append(ControlResult("No shared folders", "pass" if not shares else "fail", "None" if not shares else ", ".join(shares)))
    clipboard = info.get("clipboard", info.get("ClipboardMode", "disabled"))
    controls.append(ControlResult("Clipboard disabled", "pass" if clipboard in {"disabled", "0"} else "fail", clipboard or "unknown"))
    drag = info.get("draganddrop", info.get("DragAndDrop", "disabled"))
    controls.append(ControlResult("Drag and drop disabled", "pass" if drag in {"disabled", "0"} else "fail", drag or "unknown"))
    usb = info.get("usb", "off")
    controls.append(ControlResult("USB disabled", "pass" if usb in {"off", "disabled", "0"} else "fail", usb or "unknown"))
    if not present and not info:
        for control in controls:
            if control.name != "Virtual machine present":
                control.status = "not_tested"
                control.detail = "Not tested because the virtual machine was not found"
    return controls


def interrupted_transfer_leftovers(data_dir: Path, ignore: set[str] | None = None) -> list[str]:
    inbox = data_dir / "sandbox" / "inbox"
    leftovers: list[str] = []
    ignored = ignore or set()
    if not inbox.exists():
        return leftovers
    for path in sorted(inbox.iterdir(), key=lambda item: item.name):
        stem = path.stem if path.suffix.lower() == ".iso" else path.name
        if stem in PROTECTED_HISTORICAL_TRANSFER or path.name in PROTECTED_HISTORICAL_TRANSFER:
            continue
        if stem in ignored or path.name in ignored:
            continue
        if path.is_file() and path.suffix.lower() == ".iso":
            leftovers.append(path.name)
            continue
        if path.is_dir() and path.name.startswith("INV-") and (path / "findings.json").exists():
            leftovers.append(f"{path.name}/findings.json")
    return leftovers


def _attached_media(info: dict[str, str]) -> list[str]:
    attached: list[str] = []
    for key, value in info.items():
        lowered_key = key.lower()
        lowered = value.lower()
        if not value or lowered in {"none", "emptydrive"}:
            continue
        if any(token in lowered_key for token in ("imageuuid", "nonrotational", "discard", "tempeject", "hotpluggable")):
            continue
        medium = lowered.endswith(".iso") or "dvddrive" in lowered or lowered.endswith(".iso\"")
        optical_port = bool(
            (lowered_key.startswith("sata") or lowered_key.startswith("ide") or "controller-" in lowered_key)
            and ("-1-0" in lowered_key or "-0-1" in lowered_key or lowered_key.endswith("-1-0") or lowered_key.endswith("-0-1"))
        )
        ide_attached = lowered_key.startswith("ide") and "controller-" in lowered_key
        if medium or optical_port or ide_attached:
            attached.append(f"{key}={value}")
    return attached


class SandboxManager:
    def __init__(self, vm_name: str, data_dir: Path, runner=None):
        self.vm_name = vm_name
        self.data_dir = data_dir
        self.runner = runner or _default_runner

    def preflight(self, ignore_transfer: str | None = None) -> PreflightReport:
        checked = datetime.now(timezone.utc).isoformat()
        if shutil.which("VBoxManage") is None and self.runner is _default_runner:
            return PreflightReport(
                False,
                False,
                [ControlResult("VirtualBox available", "fail", "VBoxManage is not on PATH")],
                checked,
            )
        code, output, error = self.runner(["VBoxManage", "showvminfo", self.vm_name, "--machinereadable"])
        if code != 0:
            return PreflightReport(
                False,
                False,
                [ControlResult("Virtual machine present", "fail", redact_text(error or output)[:300] or "VM lookup failed")],
                checked,
            )
        info = parse_machinereadable(output)
        recorded, recorded_uuid, _detail = recorded_snapshot_identity(self.data_dir)
        modified = current_state_modified(info.get("CfgFile"))
        controls = evaluate_machine_info(info, self.vm_name, recorded, recorded_uuid, modified)
        leftovers = interrupted_transfer_leftovers(self.data_dir, {ignore_transfer} if ignore_transfer else None)
        controls.append(
            ControlResult(
                "No interrupted transfer media",
                "pass" if not leftovers else "fail",
                "None" if not leftovers else ", ".join(leftovers),
            )
        )
        passed = all(item.status == "pass" for item in controls if item.mandatory)
        return PreflightReport(True, passed, controls, checked)

    def build_iso(self, filename: str, content: bytes) -> bytes:
        import pycdlib

        iso = pycdlib.PyCdlib()
        iso.new(joliet=3)
        iso.add_fp(io.BytesIO(content), len(content), "/EVIDENCE.BIN;1", joliet_path="/evidence.bin")
        meta = json.dumps({"filename": Path(filename).name, "size": len(content)}).encode("utf-8")
        iso.add_fp(io.BytesIO(meta), len(meta), "/META.TXT;1", joliet_path="/meta.json")
        out = io.BytesIO()
        iso.write_fp(out)
        iso.close()
        return out.getvalue()


    def _sata_controller(self) -> str | None:
        code, output, _error = self.runner(["VBoxManage", "showvminfo", self.vm_name, "--machinereadable"])
        if code != 0:
            return None
        info = parse_machinereadable(output)
        for key, value in info.items():
            if key.startswith("storagecontrollername") and "sata" in value.lower():
                return value
        return None

    def analyse(self, iso_path: Path, expected_sha256: str | None = None) -> tuple[bool, str, bytes | None]:
        password = self.data_dir / "sandbox" / "guest.pass"
        if not password.exists():
            return (
                False,
                "Guest export channel is not configured. Provision the analysis VM and store its export password in data/sandbox/guest.pass on the host.",
                None,
            )
        if not expected_sha256:
            return False, "Sandbox analysis requires the original evidence hash", None
        ready = False
        ready_detail = "Guest Additions and the guest service did not become ready"
        boot_attempts = 0
        boot_started = time.monotonic()
        for attempt in range(1, 4):
            boot_attempts = attempt
            started, start_detail = self._restore_attach_and_start(iso_path)
            if not started:
                return False, start_detail, None
            ready, ready_detail = self.wait_for_guest()
            if ready:
                break
            self.restore()
            ready_detail = f"{ready_detail} after boot attempt {attempt}"
        boot_seconds = int(time.monotonic() - boot_started)
        if not ready:
            self.restore()
            return False, ready_detail, None
        copied, copy_detail = self._install_guest_agent(password)
        if not copied:
            self.restore()
            return False, copy_detail, None
        rules_ok, rules_detail = self._install_guest_yara_rules(password)
        if not rules_ok:
            self.restore()
            return False, rules_detail, None
        gitleaks_ok, gitleaks_detail = self._install_guest_gitleaks(password)
        if not gitleaks_ok:
            self.restore()
            return False, gitleaks_detail, None
        agent_code, agent_output, agent_error = self.runner(
            [
                "VBoxManage",
                "guestcontrol",
                self.vm_name,
                "run",
                "--username",
                "sentinel",
                "--passwordfile",
                str(password),
                "--exe",
                "/usr/bin/python3",
                "--timeout",
                "180000",
                "--wait-stdout",
                "--wait-stderr",
                "--",
                "/opt/sentinel/analysis_agent/agent.py",
            ]
        )
        if agent_code != 0:
            self.restore()
            return False, redact_text(agent_error or agent_output)[:400] or "Guest analysis agent failed", None
        out_dir = self.data_dir / "sandbox" / "inbox" / iso_path.stem
        out_dir.mkdir(parents=True, exist_ok=True)
        exported = out_dir / "findings.json"
        payload: bytes | None = None
        detail = "The sandbox did not return a findings export"
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            if exported.exists():
                exported.unlink()
            code, output, error = self.runner(
                [
                    "VBoxManage",
                    "guestcontrol",
                    self.vm_name,
                    "copyfrom",
                    "--username",
                    "sentinel",
                    "--passwordfile",
                    str(password),
                    "/opt/sentinel/outbox/findings.json",
                    str(exported),
                ]
            )
            if code == 0 and exported.exists() and _export_ready(exported, expected_sha256):
                payload = exported.read_bytes()
                detail = f"Export collected and the clean snapshot was restored after {boot_attempts} boot attempt(s) in {boot_seconds}s"
                break
            detail = redact_text(error or output)[:400] or detail
            time.sleep(5)
        restored, restore_detail = self.restore()
        if payload is None:
            return False, detail, None
        try:
            document = validate_export(payload)
        except ValueError as exc:
            return False, str(exc), None
        if expected_sha256 and document.evidence_sha256 != expected_sha256:
            return False, "Sandbox export hash does not match the original evidence", None
        if not document.scanners:
            return False, "Sandbox export did not include per-scanner status", None
        if document.errors:
            return False, "Sandbox export reported errors: " + "; ".join(document.errors)[:400], None
        if document.behaviour is None:
            return False, "Sandbox export did not include a guest behaviour record", None
        if document.behaviour.host_execution:
            return False, "Sandbox export claimed host execution, which is not allowed", None
        if not restored:
            return False, restore_detail, payload
        return True, detail, payload

    def _restore_attach_and_start(self, iso_path: Path) -> tuple[bool, str]:
        restored, detail = self.restore()
        if not restored:
            return False, detail
        preflight = self.preflight(ignore_transfer=iso_path.stem)
        if not preflight.passed:
            failed = [item.name for item in preflight.controls if item.mandatory and item.status != "pass"]
            return False, "Sandbox preflight failed after snapshot restore: " + ", ".join(failed)
        controller = self._sata_controller()
        if controller is None:
            self.restore()
            return False, "The analysis VM has no SATA controller for the evidence disc"
        self.runner(
            ["VBoxManage", "storageattach", self.vm_name, "--storagectl", controller, "--port", "1", "--medium", "none"]
        )
        code, output, error = self.runner(
            [
                "VBoxManage",
                "storageattach",
                self.vm_name,
                "--storagectl",
                controller,
                "--port",
                "1",
                "--type",
                "dvddrive",
                "--medium",
                str(iso_path),
            ]
        )
        if code != 0:
            self.restore()
            return False, redact_text(error or output)[:400] or "Could not attach the evidence ISO"
        code, output, error = self.runner(["VBoxManage", "startvm", self.vm_name, "--type", "headless"])
        if code != 0:
            self.restore()
            return False, redact_text(error or output)[:400] or "Could not start the analysis VM"
        return True, "Analysis VM started"

    def wait_for_guest(self, timeout: int = 180) -> tuple[bool, str]:
        deadline = time.monotonic() + timeout
        last = "Guest Additions and the guest service did not become ready"
        while time.monotonic() < deadline:
            additions = self._guest_property("/VirtualBox/GuestAdd/Version")
            service = self._guest_property("/VirtualBox/GuestInfo/OS/Product")
            if additions and service:
                return True, f"Guest Additions {additions} and guest service are ready"
            last = "Waiting for Guest Additions and the guest service"
            time.sleep(3)
        return False, last

    def _guest_property(self, name: str) -> str | None:
        code, output, _error = self.runner(["VBoxManage", "guestproperty", "get", self.vm_name, name])
        if code != 0:
            return None
        text = (output or "").strip()
        if not text or text.lower().startswith("no value set"):
            return None
        if text.lower().startswith("value:"):
            text = text.split(":", 1)[1].strip()
        return text or None

    def restore(self) -> tuple[bool, str]:
        powered, power_detail = self.power_off()
        if not powered:
            return False, power_detail
        last = "Snapshot restore failed"
        for _attempt in range(8):
            code, output, error = self.runner(["VBoxManage", "snapshot", self.vm_name, "restore", "clean"])
            if code == 0:
                self.detach_evidence_medium()
                return True, "Clean snapshot restored"
            last = redact_text(error or output)[:400] or last
            time.sleep(2)
        return False, last

    def power_off(self) -> tuple[bool, str]:
        code, output, error = self.runner(["VBoxManage", "showvminfo", self.vm_name, "--machinereadable"])
        if code != 0:
            return False, redact_text(error or output)[:400] or "Could not read the analysis VM state"
        info = parse_machinereadable(output)
        state = (info.get("VMState") or "").lower()
        if not state:
            return False, "Analysis VM state was not reported"
        if state == "poweroff":
            return True, "Analysis VM is powered off"
        off_code, off_output, off_error = self.runner(["VBoxManage", "controlvm", self.vm_name, "poweroff"])
        if off_code != 0:
            return False, redact_text(off_error or off_output)[:400] or "Could not power off the analysis VM"
        verify_code, verify_output, verify_error = self.runner(["VBoxManage", "showvminfo", self.vm_name, "--machinereadable"])
        verify = parse_machinereadable(verify_output) if verify_code == 0 else {}
        if (verify.get("VMState") or "").lower() != "poweroff":
            return False, redact_text(verify_error or verify_output)[:400] or "Analysis VM did not power off"
        return True, "Analysis VM powered off"

    def _install_guest_agent(self, password: Path) -> tuple[bool, str]:
        agent_dir = ROOT / "sandbox" / "analysis_agent"
        copies = [
            (agent_dir / "agent.py", "/opt/sentinel/analysis_agent/agent.py"),
            (agent_dir / "dynamic.py", "/opt/sentinel/analysis_agent/dynamic.py"),
            (ROOT / "backend" / "app" / "core" / "redact.py", "/opt/sentinel/app/core/redact.py"),
        ]
        scanner_dir = ROOT / "backend" / "app" / "scanners"
        for scanner in sorted(scanner_dir.glob("*.py")):
            copies.append((scanner, f"/opt/sentinel/app/scanners/{scanner.name}"))
        for source, destination in copies:
            if not source.is_file():
                return False, f"Guest analysis file is missing: {source.name}"
            code, output, error = self.runner(
                [
                    "VBoxManage",
                    "guestcontrol",
                    self.vm_name,
                    "copyto",
                    "--username",
                    "sentinel",
                    "--passwordfile",
                    str(password),
                    str(source),
                    destination,
                ]
            )
            if code != 0:
                return False, redact_text(error or output)[:400] or f"Could not copy {source.name} into the analysis VM"
        return True, "Guest analysis agent copied"

    def _guest_mkdir(self, password: Path, destination: str) -> tuple[bool, str]:
        code, output, error = self.runner(
            [
                "VBoxManage",
                "guestcontrol",
                self.vm_name,
                "mkdir",
                "--parents",
                "--username",
                "sentinel",
                "--passwordfile",
                str(password),
                destination,
            ]
        )
        if code != 0:
            return False, redact_text(error or output)[:400] or f"Could not create {destination} in the analysis VM"
        return True, destination

    def _guest_copyto(self, password: Path, source: Path, destination: str) -> tuple[bool, str]:
        code, output, error = self.runner(
            [
                "VBoxManage",
                "guestcontrol",
                self.vm_name,
                "copyto",
                "--username",
                "sentinel",
                "--passwordfile",
                str(password),
                str(source),
                destination,
            ]
        )
        if code != 0:
            return False, redact_text(error or output)[:400] or f"Could not copy {source.name} into the analysis VM"
        return True, destination

    def _install_guest_yara_rules(self, password: Path) -> tuple[bool, str]:
        rules = ROOT / "sandbox" / "rules" / "sentinel.yar"
        if not rules.is_file():
            return False, "YARA rules file is missing on the host"
        created, detail = self._guest_mkdir(password, "/opt/sentinel/sandbox/rules")
        if not created:
            return False, detail
        copied, copy_detail = self._guest_copyto(password, rules, "/opt/sentinel/sandbox/rules/sentinel.yar")
        if not copied:
            return False, copy_detail
        return True, "YARA rules copied"

    def _install_guest_gitleaks(self, password: Path) -> tuple[bool, str]:
        binary = self.data_dir / "sandbox" / "tools" / "gitleaks-linux" / "gitleaks"
        config = self.data_dir / "sandbox" / "tools" / "gitleaks-linux" / "gitleaks.toml"
        copy_detail = "Host Gitleaks copy is absent; guest snapshot copy remains the scan path"
        if binary.is_file():
            created, detail = self._guest_mkdir(password, "/opt/sentinel/bin")
            if not created:
                return False, detail
            copied, copy_detail = self._guest_copyto(password, binary, "/opt/sentinel/bin/gitleaks")
            if not copied:
                time.sleep(2)
                copied, copy_detail = self._guest_copyto(password, binary, "/opt/sentinel/bin/gitleaks")
            if not copied:
                ready, ready_detail = self._wait_guest_gitleaks_ready(password)
                if not ready:
                    return False, copy_detail or ready_detail
            if config.is_file():
                config_ok, config_detail = self._guest_copyto(password, config, "/opt/sentinel/bin/gitleaks.toml")
                if not config_ok:
                    time.sleep(1)
                    config_ok, config_detail = self._guest_copyto(password, config, "/opt/sentinel/bin/gitleaks.toml")
                if not config_ok and not self._guest_file_exists(password, "/opt/sentinel/bin/gitleaks.toml"):
                    return False, config_detail
            chmod_ok, chmod_detail = self._chmod_guest_gitleaks(password)
            if not chmod_ok:
                ready, ready_detail = self._wait_guest_gitleaks_ready(password)
                if not ready:
                    return False, chmod_detail or ready_detail
        ready, ready_detail = self._wait_guest_gitleaks_ready(password)
        if not ready:
            return False, ready_detail or "Guest Gitleaks is not usable after copy"
        return True, "Gitleaks copied" if binary.is_file() else copy_detail

    def _chmod_guest_gitleaks(self, password: Path) -> tuple[bool, str]:
        last = "Could not mark guest Gitleaks executable"
        for attempt in range(2):
            code, output, error = self.runner(
                [
                    "VBoxManage",
                    "guestcontrol",
                    self.vm_name,
                    "run",
                    "--username",
                    "sentinel",
                    "--passwordfile",
                    str(password),
                    "--exe",
                    "/bin/chmod",
                    "--timeout",
                    "30000",
                    "--",
                    "+x",
                    "/opt/sentinel/bin/gitleaks",
                ]
            )
            if code == 0:
                return True, "Guest Gitleaks marked executable"
            last = redact_text(error or output)[:400] or last
            if attempt == 0:
                time.sleep(1)
        return False, last

    def _guest_file_exists(self, password: Path, destination: str) -> bool:
        code, _output, _error = self.runner(
            [
                "VBoxManage",
                "guestcontrol",
                self.vm_name,
                "run",
                "--username",
                "sentinel",
                "--passwordfile",
                str(password),
                "--exe",
                "/usr/bin/test",
                "--timeout",
                "15000",
                "--",
                "-f",
                destination,
            ]
        )
        return code == 0

    def _guest_gitleaks_status(self, password: Path) -> tuple[bool, str]:
        if not self._guest_file_exists(password, "/opt/sentinel/bin/gitleaks"):
            return False, "Guest Gitleaks binary is missing after copy"
        code, output, error = self.runner(
            [
                "VBoxManage",
                "guestcontrol",
                self.vm_name,
                "run",
                "--username",
                "sentinel",
                "--passwordfile",
                str(password),
                "--exe",
                "/opt/sentinel/bin/gitleaks",
                "--timeout",
                "30000",
                "--wait-stdout",
                "--wait-stderr",
                "--",
                "version",
            ]
        )
        text = f"{output} {error}".strip()
        if code != 0:
            detail = redact_text(text)[:240] or f"exit {code}"
            return False, f"Guest Gitleaks version check failed: {detail}"
        if "8." not in text:
            detail = redact_text(text)[:240] or "no version text"
            return False, f"Guest Gitleaks version check did not report an 8.x version: {detail}"
        return True, "Guest Gitleaks 8.x is usable"

    def _wait_guest_gitleaks_ready(self, password: Path, attempts: int = 4) -> tuple[bool, str]:
        last = "Guest Gitleaks is not usable after copy"
        for attempt in range(attempts):
            ready, last = self._guest_gitleaks_status(password)
            if ready:
                return True, last
            if attempt + 1 < attempts:
                time.sleep(1)
        return False, last

    def _guest_gitleaks_ready(self, password: Path) -> bool:
        ready, _detail = self._guest_gitleaks_status(password)
        return ready

    def apply_offline_signatures(self, files: list[Path]) -> tuple[bool, str]:
        password = self.data_dir / "sandbox" / "guest.pass"
        if not password.exists():
            return False, "Guest export channel is not configured"
        if not files:
            return False, "No verified local signature media was supplied"
        restored, restore_detail = self.restore()
        if not restored:
            return False, restore_detail
        preflight = self.preflight()
        if not preflight.passed:
            failed = [item.name for item in preflight.controls if item.mandatory and item.status != "pass"]
            return False, "Sandbox preflight failed before offline signature copy: " + ", ".join(failed)
        nic_ok = any(item.name == "Network isolation" and item.status == "pass" for item in preflight.controls)
        if not nic_ok:
            return False, "Refusing offline signature copy because the analysis VM network isolation check failed"
        code, output, error = self.runner(["VBoxManage", "startvm", self.vm_name, "--type", "headless"])
        if code != 0:
            self.restore()
            return False, redact_text(error or output)[:400] or "Could not start the analysis VM"
        ready, ready_detail = self.wait_for_guest()
        if not ready:
            self.restore()
            return False, ready_detail
        clam_ok, clam_detail = self._guest_mkdir(password, "/opt/sentinel/clamdb")
        rules_ok, rules_detail = self._guest_mkdir(password, "/opt/sentinel/sandbox/rules")
        if not clam_ok or not rules_ok:
            self.restore()
            return False, clam_detail if not clam_ok else rules_detail
        for source in files:
            suffix = source.suffix.lower()
            if suffix in {".cvd", ".cld"}:
                destination = f"/opt/sentinel/clamdb/{source.name}"
            elif suffix in {".yar", ".yara"}:
                destination = f"/opt/sentinel/sandbox/rules/{source.name}"
            else:
                self.restore()
                return False, f"Unsupported local signature media: {source.name}"
            copied, copy_detail = self._guest_copyto(password, source, destination)
            if not copied:
                self.restore()
                return False, copy_detail
        powered, power_detail = self.power_off()
        if not powered:
            self.restore()
            return False, power_detail
        taken, take_detail = self._retake_clean_snapshot("Phase 6 offline signature media")
        if not taken:
            return False, take_detail
        return True, "Verified local signature media copied and clean snapshot retaken"

    def _retake_clean_snapshot(self, description: str) -> tuple[bool, str]:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        fresh = f"clean-phase6-{stamp}"
        code, output, error = self.runner(["VBoxManage", "snapshot", self.vm_name, "take", fresh, "--description", description])
        if code != 0:
            return False, redact_text(error or output)[:400] or "Could not take a new clean snapshot"
        renamed_old, old_output, old_error = self.runner(["VBoxManage", "snapshot", self.vm_name, "edit", "clean", "--name", f"clean-pre-phase6-{stamp}"])
        if renamed_old != 0:
            return False, redact_text(old_error or old_output)[:400] or "Could not rename the previous clean snapshot"
        renamed_new, new_output, new_error = self.runner(["VBoxManage", "snapshot", self.vm_name, "edit", fresh, "--name", "clean"])
        if renamed_new != 0:
            return False, redact_text(new_error or new_output)[:400] or "Could not name the new snapshot clean"
        listed, listing, list_error = self.runner(["VBoxManage", "snapshot", self.vm_name, "list", "--machinereadable"])
        if listed != 0:
            return False, redact_text(list_error or listing)[:400] or "Could not list snapshots after retake"
        info = parse_machinereadable(listing)
        uuid = info.get("CurrentSnapshotUUID") or ""
        record = {
            "vm": self.vm_name,
            "recorded": datetime.now(timezone.utc).isoformat(),
            "listing": listing,
            "uuid": uuid,
        }
        path = self.data_dir / "sandbox" / "clean-snapshot.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        return True, f"Snapshot clean recorded. UUID {uuid}"

    def detach_evidence_medium(self) -> None:
        controller = self._sata_controller()
        if controller is None:
            return
        self.runner(
            ["VBoxManage", "storageattach", self.vm_name, "--storagectl", controller, "--port", "1", "--medium", "none"]
        )


def _export_ready(path: Path, expected_sha256: str | None = None) -> bool:
    try:
        payload = path.read_bytes()
        document = validate_export(payload)
    except (OSError, ValueError):
        return False
    if not document.scanners:
        return False
    if document.behaviour is None or document.behaviour.host_execution:
        return False
    if expected_sha256 and document.evidence_sha256 != expected_sha256:
        return False
    return True


def validate_export(payload: bytes) -> ExportDocument:
    if len(payload) > 5_000_000:
        raise ValueError("Sandbox export exceeds the size limit")
    if b"\x00" in payload:
        raise ValueError("Sandbox export contains binary content")
    try:
        document = ExportDocument.model_validate_json(payload)
    except ValidationError as exc:
        raise ValueError("Sandbox export failed schema validation") from exc
    if document.evidence_sha256 == EMPTY_SHA256 or set(document.evidence_sha256) == {"0"}:
        raise ValueError("Sandbox export hash is stale or empty")
    if not document.scanners:
        raise ValueError("Sandbox export did not include per-scanner status")
    for finding in document.findings:
        finding.evidence = redact_text(finding.evidence)
        finding.description = redact_text(finding.description)
        finding.title = redact_text(finding.title)
    for scanner in document.scanners:
        if scanner.error:
            scanner.error = redact_text(scanner.error)[:400]
    for index, error in enumerate(document.errors):
        document.errors[index] = redact_text(error)[:400]
    if document.behaviour is not None:
        document.behaviour.stdout = redact_text(document.behaviour.stdout)[:2000]
        document.behaviour.stderr = redact_text(document.behaviour.stderr)[:2000]
        document.behaviour.reason = redact_text(document.behaviour.reason)[:400]
    return document


def _default_runner(args: list[str]) -> tuple[int, str, str]:
    if shutil.which(args[0]) is None:
        return 127, "", f"{args[0]} is not on PATH"
    timeout = 60
    if args[1:2] == ["startvm"]:
        timeout = 120
    if args[1:2] == ["guestcontrol"] and "run" in args:
        timeout = 200
    try:
        completed = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", exc.__class__.__name__
    return completed.returncode, completed.stdout, completed.stderr

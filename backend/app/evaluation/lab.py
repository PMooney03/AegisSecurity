from __future__ import annotations

import random
import time
from pathlib import Path

import psutil

from app.integrity.engine import diff_observations, scan_directory, sign_manifest, manifest_records, verify_manifest
from app.scanners.registry import coverage_status, scan_file

MEDIUM = {"medium", "high", "critical"}


def generate_dataset(root: Path, count: int = 1000, seed: int = 2026) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    labels = []
    positives = min(150, count // 5)
    statics = min(100, count // 8)
    mismatches = min(50, count // 16)
    for index in range(count):
        path = root / f"file-{index:04d}.py"
        kind = "benign"
        if index < positives:
            kind = "secret"
            path.write_text(_secret(index), encoding="utf-8")
        elif index < positives + statics:
            kind = "static"
            path.write_text(_static(index), encoding="utf-8")
        elif index < positives + statics + mismatches:
            kind = "mismatch"
            path = root / f"file-{index:04d}.png"
            path.write_bytes(b"MZ" + b"\x00sentinel-fixture".ljust(64, b"\x00"))
        else:
            path.write_text(_benign(index, rng), encoding="utf-8")
        labels.append({"path": path.name, "label": kind})
    manifest = {"version": f"synthetic-{seed}-{count}", "files": labels}
    (root / "manifest.json").write_text(__import__("json").dumps(manifest), encoding="utf-8")
    return manifest


def evaluate(root: Path, fingerprint_key: bytes) -> dict:
    import json

    started = time.perf_counter()
    process = psutil.Process()
    cpu_before = process.cpu_percent(interval=None)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    counts = {name: {"tp": 0, "fp": 0, "tn": 0, "fn": 0} for name in ("secrets", "static", "inspection")}
    leaked = []
    for item in manifest["files"]:
        path = root / item["path"]
        executions = scan_file(path, fingerprint_key, include_external=False)
        findings = [finding for execution in executions for finding in execution.findings if finding.status != "duplicate"]
        rendered = "\n".join(finding.evidence + finding.description for finding in findings)
        if "AKIAFAKE" in rendered or "BEGIN PRIVATE KEY" in rendered:
            leaked.append(item["path"])
        medium = {finding.category for finding in findings if finding.severity in MEDIUM}
        _score(counts["secrets"], item["label"] == "secret", "secret" in medium)
        _score(counts["static"], item["label"] == "static", "suspicious_indicator" in medium)
        _score(counts["inspection"], item["label"] == "mismatch", "file_mismatch" in medium)
    duration = time.perf_counter() - started
    files = len(manifest["files"])
    integrity = _integrity()
    memory = process.memory_info().rss
    return {
        "dataset": manifest["version"],
        "files": files,
        "duration_seconds": round(duration, 3),
        "files_per_second": round(files / duration, 2) if duration else None,
        "cpu_percent_sample": process.cpu_percent(interval=None) or cpu_before,
        "memory_rss_bytes": memory,
        "tasks": {name: _rates(bucket) for name, bucket in counts.items()},
        "integrity": integrity,
        "credential_leakage": {"files": leaked, "count": len(leaked)},
        "external_scanners": "not included in this measurement",
        "methodology": "File-level labels from the seeded generator. A positive is a medium-or-higher finding in the expected category. Informational placeholder matches are not positives.",
        "limitations": [
            "External signature engines are reported separately and are not required for this score.",
            "The fixtures are synthetic and inert.",
            "Results describe this dataset only.",
        ],
    }


def _score(bucket: dict, expected: bool, detected: bool) -> None:
    if expected and detected:
        bucket["tp"] += 1
    elif expected and not detected:
        bucket["fn"] += 1
    elif not expected and detected:
        bucket["fp"] += 1
    else:
        bucket["tn"] += 1


def _rates(bucket: dict) -> dict:
    tp, fp, fn, tn = bucket["tp"], bucket["fp"], bucket["fn"], bucket["tn"]
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)) if precision and recall else None
    fpr = fp / (fp + tn) if fp + tn else None
    return bucket | {
        "precision": _round(precision),
        "recall": _round(recall),
        "f1": _round(f1),
        "false_positive_rate": _round(fpr),
    }


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 4)


def _secret(index: int) -> str:
    token = f"AKIAFAKEKEY{index:07d}"[:20]
    # AKIA + 16 alphanumerics. FAKEKEY0000000 is 16 when index is 7 digits and prefix is sized.
    body = f"FAKE{index:012d}"[:16]
    return (
        "# SENTINEL synthetic fixture. This file is not executed.\n"
        f"TOKEN = \"AKIA{body}\"\n"
        "ENDPOINT = \"https://updates.example.test/callback\"\n"
        "ADDRESS = \"203.0.113.50\"\n"
    )


def _static(index: int) -> str:
    return (
        "# SENTINEL synthetic fixture. The string below is not called.\n"
        f"INDICATOR_{index} = \"os.system('echo sentinel-synthetic')\"\n"
        "OTHER = \"Invoke-Expression sentinel-synthetic\"\n"
    )


def _benign(index: int, rng: random.Random) -> str:
    return (
        f"def add_{index}(left, right):\n"
        "    \"\"\"Add two numbers. Configure the password in an environment variable.\"\"\"\n"
        "    return left + right\n"
        f"VALUE = {rng.randint(1, 100)}\n"
    )


def _integrity() -> dict:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "keep.txt").write_text("alpha", encoding="utf-8")
        (root / "change.txt").write_text("before", encoding="utf-8")
        (root / "remove.txt").write_text("gone", encoding="utf-8")
        before, _ = scan_directory(root, [])
        key = b"evaluation-baseline-key"
        signature = sign_manifest(manifest_records(before), key)
        (root / "added.txt").write_text("new", encoding="utf-8")
        (root / "change.txt").write_text("after", encoding="utf-8")
        (root / "remove.txt").unlink()
        after, _ = scan_directory(root, [])
        changes = {item.kind for item in diff_observations(before, after)}
        tampered = manifest_records(before)
        tampered[0]["sha256"] = "0" * 64
        return {
            "added_detected": "added" in changes,
            "modified_detected": "modified" in changes,
            "deleted_detected": "deleted" in changes,
            "baseline_tamper_detected": not verify_manifest(tampered, signature, key),
            "baseline_intact": verify_manifest(manifest_records(before), signature, key),
        }


def _coverage_unused() -> None:
    coverage_status([])

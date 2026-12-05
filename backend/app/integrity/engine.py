from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from app.core.canon import canonical, mac_hex, verify_mac

EXEC_EXTENSIONS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".com", ".scr", ".msi", ".sys"}
CHUNK = 1024 * 1024


@dataclass
class Observation:
    relative_path: str
    sha256: str | None
    size: int | None
    created: float | None
    modified: float | None
    file_type: str
    mode: int | None
    kind: str
    detail: str = ""


@dataclass
class Change:
    kind: str
    path: str
    old_hash: str | None
    new_hash: str | None
    detail: dict = field(default_factory=dict)


def hash_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def path_is_inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def is_junction(path: Path) -> bool:
    checker = getattr(path, "is_junction", None)
    if not callable(checker):
        return False
    try:
        return bool(checker())
    except OSError:
        return False


def link_target_inside(root: Path, link: Path) -> bool:
    try:
        raw = os.readlink(link)
    except OSError:
        return False
    target = Path(raw)
    if not target.is_absolute():
        target = link.parent / target
    try:
        resolved = target.resolve()
    except OSError:
        return False
    return path_is_inside(root, resolved)


def excluded(relative: str, patterns: list[str]) -> bool:
    parts = PurePosixPath(relative).parts
    for pattern in patterns:
        token = pattern.strip("/").lower()
        if not token:
            continue
        if token in {part.lower() for part in parts}:
            return True
        if relative.lower().endswith(token.lower()):
            return True
    return False


def _file_type(path: Path) -> str:
    suffix = path.suffix.lower().lstrip(".")
    return suffix or "unknown"


def scan_directory(root: Path, exclusions: list[str] | None = None) -> tuple[list[Observation], list[str]]:
    exclusions = exclusions or []
    root = root.resolve()
    observations: list[Observation] = []
    errors: list[str] = []
    if not root.is_dir():
        return [], [f"{root} is not a directory"]

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        kept: list[str] = []
        for dirname in dirnames:
            child = current / dirname
            try:
                relative = child.relative_to(root).as_posix()
            except ValueError:
                errors.append(f"Skipped path outside root: {child}")
                continue
            if excluded(relative, exclusions):
                continue
            if child.is_symlink() or is_junction(child):
                kind = "junction" if is_junction(child) else "symlink"
                inside = link_target_inside(root, child)
                observations.append(
                    Observation(
                        relative,
                        None,
                        None,
                        None,
                        None,
                        kind,
                        None,
                        "link_escape" if not inside else kind,
                        "Refused to follow a link outside the monitored directory" if not inside else "Link recorded and not followed",
                    )
                )
                continue
            kept.append(dirname)
        dirnames[:] = kept

        for filename in filenames:
            path = current / filename
            try:
                relative = path.relative_to(root).as_posix()
            except ValueError:
                errors.append(f"Skipped path outside root: {path}")
                continue
            if excluded(relative, exclusions):
                continue
            observations.append(_observe_file(root, path, relative))
    observations.sort(key=lambda item: item.relative_path)
    return observations, errors


def _observe_file(root: Path, path: Path, relative: str) -> Observation:
    if path.is_symlink() or is_junction(path):
        inside = link_target_inside(root, path)
        kind = "link_escape" if not inside else ("junction" if is_junction(path) else "symlink")
        return Observation(relative, None, None, None, None, kind, None, kind, "Link was not followed")
    try:
        info = path.lstat()
    except OSError as exc:
        return Observation(relative, None, None, None, None, "unknown", None, "unreadable", str(exc))
    if not stat.S_ISREG(info.st_mode):
        return Observation(relative, None, None, info.st_ctime, info.st_mtime, "special", info.st_mode & 0o777, "special", "Not a regular file")
    try:
        digest, size = hash_file(path)
        after = path.lstat()
    except OSError as exc:
        return Observation(relative, None, None, None, None, _file_type(path), None, "unreadable", str(exc))
    if after.st_size != size or after.st_mtime != info.st_mtime:
        return Observation(relative, None, None, info.st_ctime, info.st_mtime, _file_type(path), None, "unreadable", "File changed while it was being hashed")
    return Observation(
        relative,
        digest,
        size,
        info.st_ctime,
        info.st_mtime,
        _file_type(path),
        info.st_mode & 0o777,
        "regular",
    )


def looks_executable(obs: Observation) -> bool:
    if obs.mode and obs.mode & 0o111:
        return True
    return PurePosixPath(obs.relative_path).suffix.lower() in EXEC_EXTENSIONS


def diff_observations(previous: list[Observation], current: list[Observation]) -> list[Change]:
    prev = {item.relative_path: item for item in previous if item.kind == "regular"}
    curr = {item.relative_path: item for item in current if item.kind == "regular"}
    unreadable = {item.relative_path: item for item in current if item.kind == "unreadable"}
    changes: list[Change] = []

    for item in current:
        if item.kind == "link_escape":
            changes.append(Change("link_escape", item.relative_path, None, None, {"detail": item.detail}))

    for path, item in unreadable.items():
        old = prev.get(path)
        changes.append(Change("unreadable", path, old.sha256 if old else None, None, {"detail": item.detail}))

    for path in sorted(set(prev) & set(curr)):
        old, new = prev[path], curr[path]
        if old.sha256 != new.sha256:
            changes.append(Change("modified", path, old.sha256, new.sha256, {"old_size": old.size, "new_size": new.size}))
        elif (old.mode or 0) != (new.mode or 0):
            changes.append(Change("permission_change", path, old.sha256, new.sha256, {"old_mode": old.mode, "new_mode": new.mode}))
        elif PurePosixPath(path).suffix.lower() != PurePosixPath(path).suffix.lower():
            changes.append(Change("unchanged", path, old.sha256, new.sha256, {}))
        else:
            changes.append(Change("unchanged", path, old.sha256, new.sha256, {}))

    deleted = [path for path in prev if path not in curr and path not in unreadable]
    added = [path for path in curr if path not in prev]
    deleted_by_hash: dict[str, list[str]] = {}
    added_by_hash: dict[str, list[str]] = {}
    for path in deleted:
        deleted_by_hash.setdefault(prev[path].sha256 or "", []).append(path)
    for path in added:
        added_by_hash.setdefault(curr[path].sha256 or "", []).append(path)

    consumed_deleted: set[str] = set()
    consumed_added: set[str] = set()
    for digest, sources in deleted_by_hash.items():
        targets = added_by_hash.get(digest, [])
        if not digest or not targets:
            continue
        ambiguous = not (len(sources) == 1 and len(targets) == 1)
        if not ambiguous:
            source, target = sources[0], targets[0]
            old_suffix = PurePosixPath(source).suffix.lower()
            new_suffix = PurePosixPath(target).suffix.lower()
            kind = "extension_change" if old_suffix != new_suffix else "possible_rename"
            changes.append(
                Change(kind, target, digest, digest, {"from_path": source, "ambiguous": False, "certainty": "unique_hash_match"})
            )
            consumed_deleted.add(source)
            consumed_added.add(target)
        else:
            for target in targets:
                changes.append(
                    Change(
                        "possible_rename",
                        target,
                        digest,
                        digest,
                        {"candidate_sources": sorted(sources), "ambiguous": True, "certainty": "ambiguous"},
                    )
                )
                consumed_added.add(target)
            consumed_deleted.update(sources)

    for path in sorted(set(deleted) - consumed_deleted):
        changes.append(Change("deleted", path, prev[path].sha256, None, {}))
    for path in sorted(set(added) - consumed_added):
        changes.append(Change("added", path, None, curr[path].sha256, {}))
        if looks_executable(curr[path]):
            changes.append(Change("unexpected_executable", path, None, curr[path].sha256, {"file_type": curr[path].file_type}))
    return changes


def manifest_records(observations: list[Observation]) -> list[dict]:
    rows = []
    for item in observations:
        if item.kind != "regular":
            continue
        rows.append(
            {
                "created": item.created,
                "file_type": item.file_type,
                "mode": item.mode,
                "modified": item.modified,
                "path": item.relative_path,
                "sha256": item.sha256,
                "size": item.size,
            }
        )
    rows.sort(key=lambda row: row["path"])
    return rows


def sign_manifest(records: list[dict], key: bytes) -> str:
    return mac_hex(key, canonical(records))


def verify_manifest(records: list[dict], presented: str, key: bytes) -> bool:
    return verify_mac(key, canonical(records), presented)


def assert_monitorable(path: Path, data_dir: Path) -> Path:
    if not path.exists() or not path.is_dir():
        raise ValueError("Directory does not exist")
    resolved = path.resolve()
    if resolved.parent == resolved:
        raise ValueError("Refusing to monitor a filesystem root")
    data = data_dir.resolve()
    if resolved == data or _is_relative_to(data, resolved) or _is_relative_to(resolved, data):
        raise ValueError("Refusing to monitor the application data directory")
    return resolved


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False

"""Isolated Shadow Git Time Machine with Undo-Safe Rollback and ZIP fallback.

NEVER touches the user's .git repository, HEAD, branches, git config, or hooks.
Shadow repositories live in an OS-native local cache directory outside the
workspace so OneDrive (Windows) and iCloud (macOS) never lock shadow Git files.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import secrets
import shutil
import subprocess
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import brand
from .paths import (
    atomic_write_json,
    atomic_write_text,
    get_shadow_repo_dir,
    get_state_dir,
    get_zip_snapshot_dir,
    read_json,
    utc_now,
)

MAX_SNAPSHOT_FILE_BYTES = 20 * 1024 * 1024  # 20 MB
DEFAULT_MAX_SNAPSHOTS = 50

EXCLUDED_DIR_NAMES = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".eggs",
        "dist",
        "build",
        "out",
        "coverage",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".turbo",
        ".parcel-cache",
        "target",
        "vendor",
        ".gradle",
        ".terraform",
        ".idea",
        ".vs",
    }
)

EXCLUDED_FILE_NAMES = frozenset({".env", ".DS_Store", "Thumbs.db"})


def _excluded_dirs() -> frozenset[str]:
    # Dynamic lookup from brand.STATE_DIR so brand renames work automatically.
    return EXCLUDED_DIR_NAMES | {brand.STATE_DIR}


def is_excluded_rel_path(rel_posix: str) -> bool:
    """Return True if a normalized POSIX relative path must never be snapshotted/deleted."""
    parts = [p for p in rel_posix.split("/") if p]
    if not parts:
        return True
    excl_dirs = _excluded_dirs()
    for part in parts[:-1]:
        if part in excl_dirs:
            return True
    leaf = parts[-1]
    if leaf in excl_dirs or leaf in EXCLUDED_FILE_NAMES:
        return True
    if leaf.startswith(".env.") or leaf.endswith(".pyc"):
        return True
    return False


def _git_blob_sha1(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode("utf-8")
    return hashlib.sha1(header + data).hexdigest()


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


@dataclass
class DiffResult:
    snapshot_id: str
    backend: str
    added: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    file_diffs: dict[str, str] = field(default_factory=dict)
    unified_diff: str = ""

    @property
    def all_changed(self) -> list[str]:
        return sorted(set(self.added) | set(self.modified) | set(self.deleted))

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "backend": self.backend,
            "added": self.added,
            "modified": self.modified,
            "deleted": self.deleted,
            "all_changed": self.all_changed,
            "unified_diff": self.unified_diff,
        }


class TimeMachine:
    """Workspace snapshot, undo-safe rollback, and diff engine."""

    def __init__(self, project_root: Path, force_zip: bool = False) -> None:
        self.project_root = project_root.resolve()
        self.force_zip = force_zip
        self.git_exe = None if force_zip else shutil.which("git")
        self.shadow_git_dir = get_shadow_repo_dir(self.project_root)
        self.zip_dir = get_zip_snapshot_dir(self.project_root)
        self.snapshots_meta_path = get_state_dir(self.project_root) / "snapshots.json"

    @property
    def backend(self) -> str:
        return "shadow_git" if self.git_exe else "zip"

    def _run_git(self, args: list[str], check: bool = True) -> subprocess.CompletedProcess[bytes]:
        assert self.git_exe is not None
        empty_hooks = self.shadow_git_dir / "empty_hooks"
        empty_hooks.mkdir(parents=True, exist_ok=True)
        cmd = [
            self.git_exe,
            f"--git-dir={self.shadow_git_dir}",
            f"--work-tree={self.project_root}",
            "-c",
            f"user.name={brand.DISPLAY_NAME} TimeMachine",
            "-c",
            "user.email=timemachine@local",
            "-c",
            f"core.hooksPath={empty_hooks}",
            "-c",
            "core.quotepath=false",
            "-c",
            "core.autocrlf=false",
            "-c",
            "i18n.commitEncoding=utf-8",
            "-c",
            "i18n.logOutputEncoding=utf-8",
            *args,
        ]
        env = dict(os.environ)
        env.pop("GIT_DIR", None)
        env.pop("GIT_WORK_TREE", None)
        env.pop("GIT_INDEX_FILE", None)
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            env=env,
            timeout=60,
        )
        if check and proc.returncode != 0:
            err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Shadow Git command failed ({' '.join(args)}): {err_msg}")
        return proc

    def _scan_workspace_files(self) -> tuple[dict[str, Path], list[str]]:
        """Walk workspace returning (included_files_map, oversized_rel_paths)."""
        included: dict[str, Path] = {}
        oversized: list[str] = []
        excl_dirs = _excluded_dirs()

        for dirpath, dirnames, filenames in os.walk(self.project_root, topdown=True):
            # Prune excluded directories in-place so os.walk never enters them
            dirnames[:] = [d for d in dirnames if d not in excl_dirs]
            base = Path(dirpath)
            for fname in filenames:
                full = base / fname
                try:
                    rel = full.relative_to(self.project_root).as_posix()
                except ValueError:
                    continue
                if is_excluded_rel_path(rel):
                    continue
                try:
                    if full.is_symlink():
                        continue
                    size = full.stat().st_size
                except OSError:
                    continue
                if size > MAX_SNAPSHOT_FILE_BYTES:
                    oversized.append(rel)
                    continue
                included[rel] = full
        return included, oversized

    def _write_shadow_exclude(self, oversized: list[str]) -> None:
        info_dir = self.shadow_git_dir / "info"
        info_dir.mkdir(parents=True, exist_ok=True)
        static_patterns = [f"{d}/" for d in sorted(_excluded_dirs())] + [
            ".env",
            ".env.*",
            "*.pyc",
            ".DS_Store",
            "Thumbs.db",
        ]
        all_lines = static_patterns + [f"/{p}" for p in sorted(set(oversized))]
        atomic_write_text(info_dir / "exclude", "\n".join(all_lines) + "\n")

    def ensure_initialized(self) -> None:
        """Initialize the isolated shadow Git repository or ZIP snapshot directory."""
        if self.backend == "shadow_git":
            if not (self.shadow_git_dir / "HEAD").exists():
                self.shadow_git_dir.mkdir(parents=True, exist_ok=True)
                assert self.git_exe is not None
                proc = subprocess.run(
                    [self.git_exe, "init", "--bare", str(self.shadow_git_dir)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    stdin=subprocess.DEVNULL,
                    timeout=30,
                )
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"Failed to init shadow git: {proc.stderr.decode('utf-8', errors='replace')}"
                    )
                self._run_git(["config", "core.bare", "false"])
                self._run_git(["config", "core.autocrlf", "false"])
                self._run_git(["config", "core.quotepath", "false"])
            self._write_shadow_exclude([])
        else:
            self.zip_dir.mkdir(parents=True, exist_ok=True)

    def _load_snapshots(self) -> list[dict[str, Any]]:
        data = read_json(self.snapshots_meta_path, default=[])
        return data if isinstance(data, list) else []

    def _save_snapshots(self, entries: list[dict[str, Any]]) -> None:
        atomic_write_json(self.snapshots_meta_path, entries)

    def list_snapshots(self) -> list[dict[str, Any]]:
        return self._load_snapshots()

    def get_snapshot(self, snapshot_id: str) -> dict[str, Any] | None:
        for entry in self._load_snapshots():
            if entry.get("id") == snapshot_id:
                return entry
        return None

    def create_snapshot(self, label: str = "checkpoint") -> dict[str, Any]:
        """Create an isolated snapshot of the workspace without touching user's .git."""
        self.ensure_initialized()
        snap_id = f"snap-{utc_now().replace(':', '').replace('-', '')}-{secrets.token_hex(3)}"
        included, oversized = self._scan_workspace_files()

        if self.backend == "shadow_git":
            self._write_shadow_exclude(oversized)
            # Stage all non-excluded workspace files cleanly
            self._run_git(["add", "-A"])
            commit_msg = f"{brand.DISPLAY_NAME} snapshot [{snap_id}]: {label}"
            self._run_git(["commit", "--allow-empty", "--no-verify", "-m", commit_msg])
            commit_hash = self._run_git(["rev-parse", "HEAD"]).stdout.decode("utf-8").strip()
            entry = {
                "id": snap_id,
                "label": label,
                "backend": "shadow_git",
                "commit": commit_hash,
                "file_count": len(included),
                "skipped_oversized": len(oversized),
                "created_at": utc_now(),
            }
        else:
            self.zip_dir.mkdir(parents=True, exist_ok=True)
            zip_path = self.zip_dir / f"{snap_id}.zip"
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for rel, full in sorted(included.items()):
                    zf.write(full, arcname=rel)
            entry = {
                "id": snap_id,
                "label": label,
                "backend": "zip",
                "zip_path": str(zip_path),
                "file_count": len(included),
                "skipped_oversized": len(oversized),
                "created_at": utc_now(),
            }

        entries = self._load_snapshots()
        entries.append(entry)
        max_snaps = self._max_snapshots()
        if len(entries) > max_snaps:
            to_drop = entries[:-max_snaps]
            entries = entries[-max_snaps:]
            for old in to_drop:
                if old.get("backend") == "zip" and old.get("zip_path"):
                    try:
                        Path(str(old["zip_path"])).unlink(missing_ok=True)
                    except OSError:
                        pass
        self._save_snapshots(entries)
        return entry

    def _max_snapshots(self) -> int:
        raw = os.environ.get(brand.env_var("MAX_SNAPSHOTS"))
        if raw:
            try:
                return max(5, int(raw))
            except ValueError:
                pass
        return DEFAULT_MAX_SNAPSHOTS

    def _snapshot_tree_git(self, commit: str) -> dict[str, tuple[str, int]]:
        """Return {rel_posix: (blob_sha1, size_bytes)} for all files inside a shadow Git commit."""
        proc = self._run_git(["ls-tree", "-r", "-l", "--full-tree", "-z", commit])
        raw = proc.stdout
        tree: dict[str, tuple[str, int]] = {}
        for item in raw.split(b"\x00"):
            if not item or b"\t" not in item:
                continue
            meta_bytes, path_bytes = item.split(b"\t", 1)
            meta_parts = meta_bytes.decode("utf-8", errors="replace").split()
            if len(meta_parts) >= 4:
                blob_hash = meta_parts[2]
                try:
                    blob_size = int(meta_parts[3])
                except ValueError:
                    blob_size = -1
                rel_path = path_bytes.decode("utf-8", errors="replace")
                tree[rel_path] = (blob_hash, blob_size)
        return tree

    def _read_git_blobs_batch(self, commit: str, rel_paths: list[str]) -> dict[str, bytes]:
        """Read arbitrarily many blobs from shadow Git in ONE single `git cat-file --batch` call."""
        if not rel_paths:
            return {}
        assert self.git_exe is not None
        empty_hooks = self.shadow_git_dir / "empty_hooks"
        empty_hooks.mkdir(parents=True, exist_ok=True)
        cmd = [
            self.git_exe,
            f"--git-dir={self.shadow_git_dir}",
            "-c",
            f"core.hooksPath={empty_hooks}",
            "-c",
            "core.quotepath=false",
            "cat-file",
            "--batch",
        ]
        env = dict(os.environ)
        env.pop("GIT_DIR", None)
        env.pop("GIT_WORK_TREE", None)
        env.pop("GIT_INDEX_FILE", None)

        stdin_bytes = "".join(f"{commit}:{rel}\n" for rel in rel_paths).encode("utf-8")
        proc = subprocess.run(
            cmd,
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=120,
        )
        if proc.returncode != 0:
            err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Shadow Git batch read failed: {err_msg}")

        out = proc.stdout
        pos = 0
        result: dict[str, bytes] = {}
        for rel in rel_paths:
            nl = out.find(b"\n", pos)
            if nl == -1:
                raise RuntimeError(f"Truncated git cat-file --batch output for '{rel}'.")
            header = out[pos:nl].decode("utf-8", errors="replace")
            pos = nl + 1
            if header.endswith(" missing"):
                continue
            parts = header.split()
            if len(parts) < 3:
                raise RuntimeError(f"Unexpected git cat-file header: {header!r}")
            size = int(parts[2])
            data = out[pos : pos + size]
            pos += size + 1  # skip trailing LF delimiter
            result[rel] = data
        return result

    def diff_since(self, snapshot_id: str) -> DiffResult:
        """Compute added/modified/deleted files and unified diffs since snapshot_id."""
        entry = self.get_snapshot(snapshot_id)
        if not entry:
            raise ValueError(f"Unknown snapshot_id: {snapshot_id}")

        live_files, _ = self._scan_workspace_files()
        backend = str(entry.get("backend") or self.backend)

        added: list[str] = []
        modified: list[str] = []
        deleted: list[str] = []
        file_diffs: dict[str, str] = {}

        if backend == "shadow_git":
            commit = str(entry["commit"])
            snap_tree = self._snapshot_tree_git(commit)
            snap_paths = set(snap_tree.keys())
            live_paths = set(live_files.keys())

            live_bytes_cache: dict[str, bytes] = {}
            for rel in sorted(live_paths - snap_paths):
                added.append(rel)
                new_bytes = live_files[rel].read_bytes()
                file_diffs[rel] = _build_unified_diff(rel, b"", new_bytes)

            deleted = sorted(snap_paths - live_paths)

            for rel in sorted(live_paths & snap_paths):
                expected_sha1, expected_size = snap_tree[rel]
                full = live_files[rel]
                try:
                    live_size = full.stat().st_size
                except OSError:
                    continue
                if expected_size >= 0 and live_size != expected_size:
                    modified.append(rel)
                    live_bytes_cache[rel] = full.read_bytes()
                else:
                    new_bytes = full.read_bytes()
                    if _git_blob_sha1(new_bytes) != expected_sha1:
                        modified.append(rel)
                        live_bytes_cache[rel] = new_bytes

            # Single batched git subprocess for ALL deleted + modified blobs!
            needed_old = deleted + modified
            old_blobs = self._read_git_blobs_batch(commit, needed_old)
            for rel in deleted:
                file_diffs[rel] = _build_unified_diff(rel, old_blobs.get(rel, b""), b"")
            for rel in modified:
                file_diffs[rel] = _build_unified_diff(rel, old_blobs.get(rel, b""), live_bytes_cache[rel])
        else:
            zip_path = Path(entry["zip_path"])
            if not zip_path.exists():
                raise ValueError(f"ZIP snapshot missing on disk: {zip_path}")
            with zipfile.ZipFile(zip_path, "r") as zf:
                snap_paths = set(zf.namelist())
                live_paths = set(live_files.keys())

                for rel in sorted(live_paths - snap_paths):
                    added.append(rel)
                    file_diffs[rel] = _build_unified_diff(rel, b"", live_files[rel].read_bytes())

                for rel in sorted(snap_paths - live_paths):
                    deleted.append(rel)
                    file_diffs[rel] = _build_unified_diff(rel, zf.read(rel), b"")

                for rel in sorted(live_paths & snap_paths):
                    old_bytes = zf.read(rel)
                    new_bytes = live_files[rel].read_bytes()
                    if old_bytes != new_bytes:
                        modified.append(rel)
                        file_diffs[rel] = _build_unified_diff(rel, old_bytes, new_bytes)

        combined = "\n".join(d for d in file_diffs.values() if d)
        return DiffResult(
            snapshot_id=snapshot_id,
            backend=backend,
            added=added,
            modified=modified,
            deleted=deleted,
            file_diffs=file_diffs,
            unified_diff=combined,
        )

    def rollback(self, snapshot_id: str) -> dict[str, Any]:
        """Undo-safe rollback: saves a pre-rollback safety snapshot first, then restores cleanly."""
        target = self.get_snapshot(snapshot_id)
        if not target:
            raise ValueError(f"Unknown snapshot_id: {snapshot_id}")

        # Step 1: Always take an undo-safe safety snapshot before mutating anything
        safety_snap = self.create_snapshot(label=f"pre-rollback:{snapshot_id}")

        live_files, _ = self._scan_workspace_files()
        backend = str(target.get("backend") or self.backend)
        errors: list[str] = []

        if backend == "shadow_git":
            commit = str(target["commit"])
            target_tree = self._snapshot_tree_git(commit)
            target_paths = set(target_tree.keys())

            # Remove only non-excluded files that did not exist in target snapshot
            for rel, full in sorted(live_files.items()):
                if rel not in target_paths and not is_excluded_rel_path(rel):
                    try:
                        full.unlink()
                    except OSError as exc:
                        errors.append(f"unlink '{rel}': {exc}")
            self._prune_empty_dirs()

            # Restore ONLY files that are missing or differ from target snapshot (single batch git call!)
            to_restore: list[str] = []
            for rel in sorted(target_paths):
                if is_excluded_rel_path(rel):
                    continue
                expected_sha1, expected_size = target_tree[rel]
                dest = self.project_root / Path(rel)
                if not dest.is_file():
                    to_restore.append(rel)
                    continue
                try:
                    if expected_size >= 0 and dest.stat().st_size != expected_size:
                        to_restore.append(rel)
                    elif _git_blob_sha1(dest.read_bytes()) != expected_sha1:
                        to_restore.append(rel)
                except OSError:
                    to_restore.append(rel)

            blobs = self._read_git_blobs_batch(commit, to_restore)
            for rel in to_restore:
                if rel not in blobs:
                    errors.append(f"missing blob '{rel}' in commit {commit[:8]}")
                    continue
                dest = self.project_root / Path(rel)
                try:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(blobs[rel])
                except OSError as exc:
                    errors.append(f"restore '{rel}': {exc}")
        else:
            zip_path = Path(target["zip_path"])
            if not zip_path.exists():
                raise ValueError(f"ZIP snapshot missing on disk: {zip_path}")
            with zipfile.ZipFile(zip_path, "r") as zf:
                target_paths = set(zf.namelist())
                for rel, full in sorted(live_files.items()):
                    if rel not in target_paths and not is_excluded_rel_path(rel):
                        try:
                            full.unlink()
                        except OSError as exc:
                            errors.append(f"unlink '{rel}': {exc}")
                self._prune_empty_dirs()

                for rel in sorted(target_paths):
                    if is_excluded_rel_path(rel):
                        continue
                    dest = self.project_root / Path(rel)
                    try:
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(zf.read(rel))
                    except OSError as exc:
                        errors.append(f"restore '{rel}': {exc}")

        self._clean_stale_pycache()
        self._prune_empty_dirs()

        if errors:
            raise RuntimeError(
                f"Rollback to {snapshot_id} completed with {len(errors)} I/O error(s) "
                f"(safety snapshot preserved at {safety_snap['id']}): " + "; ".join(errors[:5])
            )

        return {
            "rolled_back_to": snapshot_id,
            "safety_snapshot_id": safety_snap["id"],
            "backend": backend,
            "timestamp": utc_now(),
        }

    def _clean_stale_pycache(self) -> None:
        """Remove __pycache__ directories under project source trees after rollback."""
        skip = {".git", brand.STATE_DIR, "node_modules", ".venv", "venv"}
        for dirpath, dirnames, _ in os.walk(self.project_root, topdown=True):
            if "__pycache__" in dirnames:
                cache_dir = Path(dirpath) / "__pycache__"
                shutil.rmtree(cache_dir, ignore_errors=True)
                dirnames.remove("__pycache__")
            dirnames[:] = [d for d in dirnames if d not in skip]

    def _prune_empty_dirs(self) -> None:
        excl = _excluded_dirs()
        for dirpath, dirnames, filenames in os.walk(self.project_root, topdown=False):
            current = Path(dirpath)
            if current == self.project_root:
                continue
            rel = current.relative_to(self.project_root).as_posix()
            if any(seg in excl for seg in rel.split("/")):
                continue
            try:
                if not any(current.iterdir()):
                    current.rmdir()
            except OSError:
                pass


def _build_unified_diff(rel_path: str, old_bytes: bytes, new_bytes: bytes) -> str:
    if _is_binary(old_bytes) or _is_binary(new_bytes):
        return f"--- a/{rel_path}\n+++ b/{rel_path}\nBinary files differ\n"
    old_lines = old_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
    new_lines = new_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
    diff_lines = difflib.unified_diff(
        old_lines,
        new_lines,
        fromfile=f"a/{rel_path}",
        tofile=f"b/{rel_path}",
    )
    return "".join(diff_lines)

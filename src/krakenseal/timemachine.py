"""Isolated Shadow Git Time Machine with Undo-Safe Rollback, Pinned Ignore Rules, Fast Stat Diff, and Prunable Root Commits.

NEVER touches the user's .git repository, HEAD, branches, git config, or hooks.
Shadow repositories live in an OS-native local cache directory outside the
workspace so OneDrive (Windows) and iCloud (macOS) never lock shadow Git files.
"""

from __future__ import annotations

import difflib
import fnmatch
import hashlib
import os
import secrets
import shutil
import subprocess
import time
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
from .security import sha256_json

MAX_SNAPSHOT_FILE_BYTES = 20 * 1024 * 1024  # 20 MB
DEFAULT_MAX_SNAPSHOTS = 50
RACY_GIT_GUARD_NS = 50_000_000  # 50ms racy-clean safety window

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
        ".dart_tool",
        "Pods",
        ".symlinks",
        ".fvm",
    }
)

EXCLUDED_FILE_NAMES = frozenset({".env", ".DS_Store", "Thumbs.db"})
PROTECTED_LOCAL_SUFFIXES = (
    ".pyc",
    ".pyo",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".log",
)


def _excluded_dirs() -> frozenset[str]:
    # Dynamic lookup from brand.STATE_DIR so brand renames work automatically.
    return EXCLUDED_DIR_NAMES | {brand.STATE_DIR}


def is_statically_excluded_rel_path(rel_posix: str) -> bool:
    """Return True if a normalized POSIX relative path is unconditionally excluded for safety."""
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
    low_leaf = leaf.lower()
    if low_leaf.startswith(".env.") or low_leaf.endswith(PROTECTED_LOCAL_SUFFIXES):
        return True
    return False


def is_excluded_rel_path(
    rel_posix: str,
    ignore_rules: list[dict[str, Any]] | None = None,
    *,
    is_dir: bool = False,
) -> bool:
    """Return True if rel_posix is excluded by static safety rules or pinned .gitignore rules."""
    if is_statically_excluded_rel_path(rel_posix):
        return True
    if rel_posix == ".gitignore" or rel_posix.endswith("/.gitignore"):
        return False
    if not ignore_rules:
        return False
    return _matches_gitignore_rules(rel_posix, is_dir=is_dir, rules=ignore_rules)


def _parse_gitignore_file(base_rel_dir: str, text: str) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line.strip():
            continue
        if line.lstrip().startswith("#") and not line.startswith("\\#"):
            continue
        if line.startswith("\\#") or line.startswith("\\!"):
            line = line[1:]
        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:]
        line = line.strip()
        if not line:
            continue
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        if not line:
            continue
        anchored = line.startswith("/") or ("/" in line)
        clean_pat = line.lstrip("/")
        rules.append(
            {
                "base": base_rel_dir,
                "negated": negated,
                "dir_only": dir_only,
                "anchored": anchored,
                "pattern": clean_pat,
            }
        )
    return rules


def collect_workspace_gitignore_rules(project_root: Path) -> list[dict[str, Any]]:
    """Collect nested .gitignore rules across the workspace in deterministic top-down order."""
    rules: list[dict[str, Any]] = []
    excl_dirs = _excluded_dirs()
    root = project_root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        dirnames[:] = sorted(d for d in dirnames if d not in excl_dirs)
        if ".gitignore" in filenames:
            gi_path = Path(dirpath) / ".gitignore"
            try:
                rel_dir = Path(dirpath).resolve().relative_to(root).as_posix()
                if rel_dir == ".":
                    rel_dir = ""
                content = gi_path.read_text(encoding="utf-8", errors="replace")
                rules.extend(_parse_gitignore_file(rel_dir, content))
            except OSError:
                continue
    return rules


def _single_rule_matches(rel_sub: str, is_dir: bool, rule: dict[str, Any]) -> bool:
    pat = str(rule.get("pattern") or "")
    if not pat:
        return False
    dir_only = bool(rule.get("dir_only"))
    anchored = bool(rule.get("anchored"))
    parts = [p for p in rel_sub.split("/") if p]
    if not parts:
        return False

    if dir_only:
        # Matches directory itself or any file inside a matching parent directory segment
        check_prefixes: list[str] = []
        if is_dir:
            check_prefixes.append(rel_sub)
        for idx in range(1, len(parts)):
            check_prefixes.append("/".join(parts[:idx]))
        for pref in check_prefixes:
            if anchored:
                if fnmatch.fnmatchcase(pref, pat) or (
                    pat.startswith("**/") and fnmatch.fnmatchcase(pref, pat[3:])
                ):
                    return True
            else:
                leaf_seg = pref.split("/")[-1]
                if fnmatch.fnmatchcase(leaf_seg, pat) or fnmatch.fnmatchcase(pref, pat):
                    return True
        return False

    if anchored:
        if fnmatch.fnmatchcase(rel_sub, pat):
            return True
        if pat.startswith("**/") and fnmatch.fnmatchcase(rel_sub, pat[3:]):
            return True
        if "/**/" in pat:
            collapsed = pat.replace("/**/", "/")
            if fnmatch.fnmatchcase(rel_sub, collapsed):
                return True
        # Also match if any parent directory matched a plain path pattern without wildcards
        if not any(ch in pat for ch in ("*", "?", "[")) and rel_sub.startswith(pat + "/"):
            return True
        return False

    # Unanchored pattern matches basename or any directory segment
    for idx, seg in enumerate(parts):
        if fnmatch.fnmatchcase(seg, pat):
            if idx < len(parts) - 1 or not dir_only:
                return True
    return fnmatch.fnmatchcase(rel_sub, pat)


def _matches_gitignore_rules(
    rel_posix: str,
    *,
    is_dir: bool,
    rules: list[dict[str, Any]],
) -> bool:
    ignored = False
    for rule in rules:
        base = str(rule.get("base") or "")
        if base:
            if not rel_posix.startswith(base + "/"):
                continue
            rel_sub = rel_posix[len(base) + 1 :]
        else:
            rel_sub = rel_posix
        if not rel_sub:
            continue
        if _single_rule_matches(rel_sub, is_dir, rule):
            ignored = not bool(rule.get("negated"))
    return ignored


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
    """Workspace snapshot, undo-safe rollback, pinned-ignore, and diff engine."""

    def __init__(self, project_root: Path, force_zip: bool = False) -> None:
        self.project_root = project_root.resolve()
        self.force_zip = force_zip
        self.git_exe = None if force_zip else shutil.which("git")
        self.shadow_git_dir = get_shadow_repo_dir(self.project_root)
        self.stat_cache_dir = self.shadow_git_dir.parent / "stat_cache"
        self.zip_dir = get_zip_snapshot_dir(self.project_root)
        self.snapshots_meta_path = get_state_dir(self.project_root) / "snapshots.json"

    @property
    def backend(self) -> str:
        return "shadow_git" if self.git_exe else "zip"

    def _snap_ref_rel(self, snapshot_id: str) -> str:
        return f"{brand.GIT_REF_PREFIX}/snapshots/{snapshot_id}"

    def _pin_ref_rel(self, snapshot_id: str) -> str:
        return f"{brand.GIT_REF_PREFIX}/pinned/{snapshot_id}"

    def _stat_cache_path(self, snapshot_id: str) -> Path:
        return self.stat_cache_dir / f"{snapshot_id}.json"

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

    def _scan_workspace_files(
        self,
        ignore_rules: list[dict[str, Any]] | None = None,
    ) -> tuple[dict[str, tuple[Path, int, int]], list[str]]:
        """Walk workspace returning ({rel: (Path, size, mtime_ns)}, oversized_rel_paths)."""
        included: dict[str, tuple[Path, int, int]] = {}
        oversized: list[str] = []
        excl_dirs = _excluded_dirs()

        for dirpath, dirnames, filenames in os.walk(self.project_root, topdown=True):
            base = Path(dirpath)
            try:
                base_rel = base.relative_to(self.project_root).as_posix()
                if base_rel == ".":
                    base_rel = ""
            except ValueError:
                continue

            # Prune statically excluded dirs; do NOT prune .gitignore dirs if negated rules exist
            has_negations = any(bool(r.get("negated")) for r in (ignore_rules or []))
            kept_dirs: list[str] = []
            for d in dirnames:
                if d in excl_dirs:
                    continue
                if not has_negations and ignore_rules:
                    d_rel = f"{base_rel}/{d}" if base_rel else d
                    if _matches_gitignore_rules(d_rel, is_dir=True, rules=ignore_rules):
                        continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in filenames:
                full = base / fname
                rel = f"{base_rel}/{fname}" if base_rel else fname
                if is_excluded_rel_path(rel, ignore_rules=ignore_rules, is_dir=False):
                    continue
                try:
                    if full.is_symlink():
                        continue
                    st = full.stat()
                except OSError:
                    continue
                if st.st_size > MAX_SNAPSHOT_FILE_BYTES:
                    oversized.append(rel)
                    continue
                included[rel] = (full, st.st_size, st.st_mtime_ns)
        return included, oversized

    def _write_shadow_exclude(self, excluded_paths: list[str]) -> None:
        info_dir = self.shadow_git_dir / "info"
        info_dir.mkdir(parents=True, exist_ok=True)
        static_patterns = (
            [f"{d}/" for d in sorted(_excluded_dirs())]
            + [
                ".env",
                ".env.*",
                "*.pyc",
                "*.pyo",
                "*.db",
                "*.sqlite",
                "*.sqlite3",
                "*.db-wal",
                "*.db-shm",
                "*.db-journal",
                "*.log",
                ".DS_Store",
                "Thumbs.db",
            ]
        )
        all_lines = static_patterns + [f"/{p}" for p in sorted(set(excluded_paths))]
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

    def read_snapshot_text(self, snapshot_id: str, rel_posix: str) -> str | None:
        """Read UTF-8 text of a single file from snapshot_id if it existed in that snapshot."""
        entry = self.get_snapshot(snapshot_id)
        if not entry:
            return None
        backend = str(entry.get("backend") or self.backend)
        if backend == "shadow_git":
            commit = str(entry.get("commit") or "")
            if not commit:
                return None
            blobs = self._read_git_blobs_batch(commit, [rel_posix])
            raw = blobs.get(rel_posix)
            return raw.decode("utf-8", errors="replace") if raw is not None else None
        zip_path = Path(str(entry.get("zip_path") or ""))
        if not zip_path.is_file():
            return None
        with zipfile.ZipFile(zip_path, "r") as zf:
            if rel_posix not in zf.namelist():
                return None
            return zf.read(rel_posix).decode("utf-8", errors="replace")

    def pin_snapshot(self, snapshot_id: str) -> bool:
        """Pin a snapshot (e.g. plan_baseline_snapshot_id) so auto-pruning never deletes it."""
        entries = self._load_snapshots()
        found = False
        commit_hash = ""
        for entry in entries:
            if entry.get("id") == snapshot_id:
                entry["pinned"] = True
                commit_hash = str(entry.get("commit") or "")
                found = True
        if not found:
            return False
        if commit_hash and self.backend == "shadow_git" and (self.shadow_git_dir / "HEAD").exists():
            pin_file = self.shadow_git_dir / self._pin_ref_rel(snapshot_id)
            atomic_write_text(pin_file, f"{commit_hash}\n")
        self._save_snapshots(entries)
        return True

    def _protected_snapshot_ids(self) -> set[str]:
        state_data = read_json(get_state_dir(self.project_root) / "state.json", default={})
        protected: set[str] = set()
        if isinstance(state_data, dict):
            for key in ("plan_baseline_snapshot_id", "task_snapshot_id", "latest_snapshot_id"):
                val = state_data.get(key)
                if isinstance(val, str) and val:
                    protected.add(val)
        return protected

    def _collect_gitignored_live_paths(self, ignore_rules: list[dict[str, Any]]) -> list[str]:
        """Return workspace-relative paths ignored by .gitignore so Shadow Git info/exclude skips them."""
        if not ignore_rules:
            return []
        ignored_paths: list[str] = []
        excl_dirs = _excluded_dirs()
        for dirpath, dirnames, filenames in os.walk(self.project_root, topdown=True):
            base = Path(dirpath)
            try:
                base_rel = base.relative_to(self.project_root).as_posix()
                if base_rel == ".":
                    base_rel = ""
            except ValueError:
                continue
            dirnames[:] = [d for d in dirnames if d not in excl_dirs]
            for fname in filenames:
                rel = f"{base_rel}/{fname}" if base_rel else fname
                if is_statically_excluded_rel_path(rel):
                    continue
                if is_excluded_rel_path(rel, ignore_rules=ignore_rules, is_dir=False):
                    ignored_paths.append(rel)
        return ignored_paths

    def create_snapshot(self, label: str = "checkpoint", *, pinned: bool = False) -> dict[str, Any]:
        """Create an isolated root-commit snapshot without touching user's .git."""
        self.ensure_initialized()
        snap_started_ns = time.time_ns()
        snap_id = f"snap-{utc_now().replace(':', '').replace('-', '')}-{secrets.token_hex(3)}"
        ignore_rules = collect_workspace_gitignore_rules(self.project_root)
        ignore_hash = sha256_json(ignore_rules)
        included, oversized = self._scan_workspace_files(ignore_rules=ignore_rules)

        entries = self._load_snapshots()
        prev_ignore_hash = str(entries[-1].get("ignore_sha256") or "") if entries else ""

        if self.backend == "shadow_git":
            gitignored_files = self._collect_gitignored_live_paths(ignore_rules)
            self._write_shadow_exclude(oversized + gitignored_files)
            if prev_ignore_hash and prev_ignore_hash != ignore_hash:
                # Drop stale cached index entries if .gitignore rules changed between snapshots
                self._run_git(["rm", "-r", "--cached", "--ignore-unmatch", "."], check=False)
            self._run_git(["add", "-A"])
            tree_hash = self._run_git(["write-tree"]).stdout.decode("utf-8").strip()
            commit_msg = f"{brand.DISPLAY_NAME} snapshot [{snap_id}]: {label}"
            commit_hash = (
                self._run_git(["commit-tree", tree_hash, "-m", commit_msg])
                .stdout.decode("utf-8")
                .strip()
            )
            ref_file = self.shadow_git_dir / self._snap_ref_rel(snap_id)
            atomic_write_text(ref_file, f"{commit_hash}\n")
            if pinned:
                pin_file = self.shadow_git_dir / self._pin_ref_rel(snap_id)
                atomic_write_text(pin_file, f"{commit_hash}\n")

            stat_map = {rel: [st_mtime_ns, st_size] for rel, (_, st_size, st_mtime_ns) in included.items()}
            atomic_write_json(
                self._stat_cache_path(snap_id),
                {"snap_started_ns": snap_started_ns, "files": stat_map},
            )
            entry: dict[str, Any] = {
                "id": snap_id,
                "label": label,
                "backend": "shadow_git",
                "commit": commit_hash,
                "ref": self._snap_ref_rel(snap_id),
                "pinned": bool(pinned),
                "file_count": len(included),
                "skipped_oversized": len(oversized),
                "ignore_sha256": ignore_hash,
                "ignore_rules": ignore_rules,
                "created_at": utc_now(),
            }
        else:
            self.zip_dir.mkdir(parents=True, exist_ok=True)
            zip_path = self.zip_dir / f"{snap_id}.zip"
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for rel, (full, _, _) in sorted(included.items()):
                    zf.write(full, arcname=rel)
            entry = {
                "id": snap_id,
                "label": label,
                "backend": "zip",
                "zip_path": str(zip_path),
                "pinned": bool(pinned),
                "file_count": len(included),
                "skipped_oversized": len(oversized),
                "ignore_sha256": ignore_hash,
                "ignore_rules": ignore_rules,
                "created_at": utc_now(),
            }

        entries.append(entry)
        max_snaps = self._max_snapshots()
        if len(entries) > max_snaps:
            entries = self._prune_excess_snapshots(entries, max_snaps)
        self._save_snapshots(entries)
        return entry

    def _prune_excess_snapshots(
        self,
        entries: list[dict[str, Any]],
        max_snaps: int,
    ) -> list[dict[str, Any]]:
        """Drop oldest unpinned snapshots and run real `git gc --prune=now` on shadow.git."""
        protected_ids = self._protected_snapshot_ids()
        excess = len(entries) - max_snaps
        if excess <= 0:
            return entries

        kept: list[dict[str, Any]] = []
        dropped: list[dict[str, Any]] = []
        # Always preserve the newest 2 snapshots (including latest safety snapshot)
        cutoff_idx = max(0, len(entries) - 2)
        for idx, item in enumerate(entries):
            sid = str(item.get("id") or "")
            is_pinned = bool(item.get("pinned")) or (sid in protected_ids) or (idx >= cutoff_idx)
            if not is_pinned and len(dropped) < excess:
                dropped.append(item)
            else:
                kept.append(item)

        dropped_git = False
        for old in dropped:
            sid = str(old.get("id") or "")
            if sid:
                try:
                    self._stat_cache_path(sid).unlink(missing_ok=True)
                except OSError:
                    pass
            if old.get("backend") == "zip" and old.get("zip_path"):
                try:
                    Path(str(old["zip_path"])).unlink(missing_ok=True)
                except OSError:
                    pass
            elif old.get("backend") == "shadow_git" and sid:
                dropped_git = True
                ref_rel = str(old.get("ref") or self._snap_ref_rel(sid))
                if self.git_exe:
                    self._run_git(["update-ref", "-d", ref_rel], check=False)
                try:
                    (self.shadow_git_dir / ref_rel).unlink(missing_ok=True)
                except OSError:
                    pass

        if dropped_git and self.git_exe and (self.shadow_git_dir / "HEAD").exists():
            # Detach/remove legacy branch ref if present from v1 so orphan GC frees unreferenced commits
            for legacy_branch in ("refs/heads/master", "refs/heads/main"):
                if (self.shadow_git_dir / legacy_branch).exists():
                    # Ensure all kept entries have explicit snapshot refs before removing legacy branch!
                    for item in kept:
                        ksid = str(item.get("id") or "")
                        kcommit = str(item.get("commit") or "")
                        if ksid and kcommit and item.get("backend") == "shadow_git":
                            rfile = self.shadow_git_dir / self._snap_ref_rel(ksid)
                            if not rfile.exists():
                                atomic_write_text(rfile, f"{kcommit}\n")
                    self._run_git(["update-ref", "-d", legacy_branch], check=False)
            self._run_git(["gc", "--prune=now", "--quiet"], check=False)

        return kept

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
        """Compute added/modified/deleted files and unified diffs since snapshot_id using pinned ignore rules."""
        entry = self.get_snapshot(snapshot_id)
        if not entry:
            raise ValueError(f"Unknown snapshot_id: {snapshot_id}")

        pinned_ignore_rules: list[dict[str, Any]] | None = entry.get("ignore_rules")
        live_files, _ = self._scan_workspace_files(ignore_rules=pinned_ignore_rules)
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

            stat_blob = read_json(self._stat_cache_path(snapshot_id), default={})
            snap_started_ns = int((stat_blob or {}).get("snap_started_ns") or 0)
            stat_files: dict[str, Any] = (
                stat_blob.get("files")
                if isinstance(stat_blob, dict) and isinstance(stat_blob.get("files"), dict)
                else {}
            )

            live_bytes_cache: dict[str, bytes] = {}
            for rel in sorted(live_paths - snap_paths):
                added.append(rel)
                new_bytes = live_files[rel][0].read_bytes()
                file_diffs[rel] = _build_unified_diff(rel, b"", new_bytes)

            deleted = sorted(snap_paths - live_paths)

            for rel in sorted(live_paths & snap_paths):
                expected_sha1, expected_size = snap_tree[rel]
                full, live_size, live_mtime_ns = live_files[rel]
                if expected_size >= 0 and live_size != expected_size:
                    modified.append(rel)
                    live_bytes_cache[rel] = full.read_bytes()
                    continue

                # Racy-clean stat fast path: skip disk read when mtime_ns & size match non-racy snapshot stat!
                cached_stat = stat_files.get(rel)
                if (
                    isinstance(cached_stat, list)
                    and len(cached_stat) == 2
                    and cached_stat[0] == live_mtime_ns
                    and cached_stat[1] == live_size
                    and snap_started_ns > 0
                    and live_mtime_ns < (snap_started_ns - RACY_GIT_GUARD_NS)
                ):
                    continue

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
                    file_diffs[rel] = _build_unified_diff(rel, b"", live_files[rel][0].read_bytes())

                for rel in sorted(snap_paths - live_paths):
                    deleted.append(rel)
                    file_diffs[rel] = _build_unified_diff(rel, zf.read(rel), b"")

                for rel in sorted(live_paths & snap_paths):
                    old_bytes = zf.read(rel)
                    new_bytes = live_files[rel][0].read_bytes()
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
        """Undo-safe rollback: saves a pre-rollback safety snapshot first, then restores cleanly without touching ignored/DB files."""
        target = self.get_snapshot(snapshot_id)
        if not target:
            raise ValueError(f"Unknown snapshot_id: {snapshot_id}")

        # Step 1: Always take an undo-safe safety snapshot before mutating anything
        safety_snap = self.create_snapshot(label=f"pre-rollback:{snapshot_id}")

        pinned_ignore_rules: list[dict[str, Any]] | None = target.get("ignore_rules")
        live_files, _ = self._scan_workspace_files(ignore_rules=pinned_ignore_rules)
        backend = str(target.get("backend") or self.backend)
        errors: list[str] = []

        if backend == "shadow_git":
            commit = str(target["commit"])
            target_tree = self._snapshot_tree_git(commit)
            target_paths = set(target_tree.keys())

            # Remove only non-excluded files (under target snapshot's pinned ignore rules) that did not exist in target snapshot
            for rel, (full, _, _) in sorted(live_files.items()):
                if rel not in target_paths and not is_excluded_rel_path(rel, ignore_rules=pinned_ignore_rules):
                    try:
                        full.unlink()
                    except OSError as exc:
                        errors.append(f"unlink '{rel}': {exc}")
            self._prune_empty_dirs(ignore_rules=pinned_ignore_rules)

            # Restore ONLY files that are missing or differ from target snapshot (single batch git call!)
            to_restore: list[str] = []
            for rel in sorted(target_paths):
                if is_excluded_rel_path(rel, ignore_rules=pinned_ignore_rules):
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
                for rel, (full, _, _) in sorted(live_files.items()):
                    if rel not in target_paths and not is_excluded_rel_path(rel, ignore_rules=pinned_ignore_rules):
                        try:
                            full.unlink()
                        except OSError as exc:
                            errors.append(f"unlink '{rel}': {exc}")
                self._prune_empty_dirs(ignore_rules=pinned_ignore_rules)

                for rel in sorted(target_paths):
                    if is_excluded_rel_path(rel, ignore_rules=pinned_ignore_rules):
                        continue
                    dest = self.project_root / Path(rel)
                    try:
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(zf.read(rel))
                    except OSError as exc:
                        errors.append(f"restore '{rel}': {exc}")

        self._clean_stale_pycache()
        self._prune_empty_dirs(ignore_rules=pinned_ignore_rules)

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

    def _prune_empty_dirs(self, ignore_rules: list[dict[str, Any]] | None = None) -> None:
        excl = _excluded_dirs()
        for dirpath, dirnames, filenames in os.walk(self.project_root, topdown=False):
            current = Path(dirpath)
            if current == self.project_root:
                continue
            rel = current.relative_to(self.project_root).as_posix()
            if any(seg in excl for seg in rel.split("/")):
                continue
            if ignore_rules and _matches_gitignore_rules(rel, is_dir=True, rules=ignore_rules):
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

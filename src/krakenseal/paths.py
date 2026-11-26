"""Cross-platform path safety, atomic file I/O, and OS-native storage paths."""

from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import json
import os
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

if os.name == "nt":
    import msvcrt
else:
    import fcntl

from . import brand

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}
_THREAD_LOCAL = threading.local()


def _get_thread_lock(key: str) -> threading.Lock:
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


@contextlib.contextmanager
def file_lock(lock_path: Path, timeout: float = 10.0) -> Iterator[None]:
    """Cross-platform re-entrant thread-safe and process-safe exclusive advisory file lock."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    key = str(lock_path.resolve())
    if os.name == "nt":
        key = key.lower()

    held: dict[str, int] = getattr(_THREAD_LOCAL, "held", None)
    if held is None:
        held = {}
        _THREAD_LOCAL.held = held

    if held.get(key, 0) > 0:
        held[key] += 1
        try:
            yield
        finally:
            held[key] -= 1
        return

    tlock = _get_thread_lock(key)
    deadline = time.monotonic() + max(0.5, timeout)

    with tlock:
        handle = lock_path.open("a+b")
        locked = False
        try:
            while True:
                try:
                    if os.name == "nt":
                        handle.seek(0)
                        if os.fstat(handle.fileno()).st_size == 0:
                            handle.write(b"\0")
                            handle.flush()
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out waiting for lock: {lock_path}")
                    time.sleep(0.015)
            held[key] = 1
            try:
                yield
            finally:
                held.pop(key, None)
        finally:
            if locked:
                try:
                    if os.name == "nt":
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                handle.close()
            except OSError:
                pass


def utc_now() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def set_owner_only_permissions(path: Path, is_dir: bool = False) -> None:
    """Restrict file or directory permissions to current user on POSIX systems."""
    if os.name == "nt":
        return
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        pass


def atomic_write_text(path: Path, content: str, owner_only: bool = False) -> None:
    """Atomically write UTF-8 text with LF newlines via temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        if owner_only:
            set_owner_only_permissions(tmp_path, is_dir=False)

        last_err: OSError | None = None
        for attempt in range(6):
            try:
                os.replace(str(tmp_path), str(path))
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.03 * (attempt + 1))
        if last_err is not None:
            raise last_err
        if owner_only:
            set_owner_only_permissions(path, is_dir=False)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def atomic_write_json(path: Path, data: Any, owner_only: bool = False) -> None:
    """Atomically write pretty UTF-8 JSON."""
    serialized = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    atomic_write_text(path, serialized, owner_only=owner_only)


def read_json(path: Path, default: Any = None) -> Any:
    """Read UTF-8 JSON file, returning default if missing or unreadable."""
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _contains_traversal(parts: tuple[str, ...]) -> bool:
    for raw in parts:
        normalized = raw.replace("\\", "/")
        if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
            return True
        if ".." in [seg for seg in normalized.split("/") if seg]:
            return True
    return False


def safe_join(root: Path, *parts: str) -> Path:
    """Safely join relative path segments under root, preventing traversal escapes."""
    if _contains_traversal(parts):
        raise ValueError(f"Path traversal or absolute segment rejected: {parts!r}")
    resolved_root = root.resolve()
    candidate = (resolved_root.joinpath(*parts)).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"Resolved path escapes root: {candidate}") from exc
    return candidate


def validate_project_root(path: Path | str) -> Path:
    """Validate and resolve an existing project directory."""
    candidate = Path(path).expanduser().resolve()
    if not candidate.exists() or not candidate.is_dir():
        raise ValueError(f"Project root does not exist or is not a directory: {candidate}")
    return candidate


def normalize_rel_path(root: Path, target: Path | str) -> str:
    """Return a normalized POSIX relative path inside root, or raise ValueError."""
    resolved_root = root.resolve()
    target_path = Path(target)
    if not target_path.is_absolute():
        resolved_target = (resolved_root / target_path).resolve()
    else:
        resolved_target = target_path.resolve()
    rel = resolved_target.relative_to(resolved_root)
    return rel.as_posix()


def normalize_pattern(pattern: str) -> str:
    """Normalize an allowed_paths entry into a clean POSIX pattern."""
    cleaned = pattern.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.rstrip("/") if cleaned != "/" else cleaned


def matches_allowed_path(rel_path: str, allowed_patterns: list[str]) -> bool:
    """Check whether a normalized POSIX relative path is permitted by allowed_patterns."""
    if not allowed_patterns:
        return False
    norm_rel = rel_path.strip().replace("\\", "/").lstrip("./")
    cmp_rel = norm_rel.lower() if os.name == "nt" else norm_rel

    for raw_pattern in allowed_patterns:
        pat = normalize_pattern(raw_pattern)
        if not pat:
            continue
        cmp_pat = pat.lower() if os.name == "nt" else pat
        if cmp_pat in ("*", "**", "."):
            return True
        if cmp_rel == cmp_pat:
            return True
        if cmp_rel.startswith(cmp_pat + "/"):
            return True
        if any(ch in cmp_pat for ch in ("*", "?", "[")):
            if fnmatch.fnmatch(cmp_rel, cmp_pat):
                return True
            # Handle "**/foo" matching root-level "foo"
            if cmp_pat.startswith("**/") and fnmatch.fnmatch(cmp_rel, cmp_pat[3:]):
                return True
    return False


def get_state_dir(project_root: Path) -> Path:
    """Return the per-project state directory (<PROJECT_ROOT>/<STATE_DIR>)."""
    return project_root.resolve() / brand.STATE_DIR


def get_project_meta_path(project_root: Path) -> Path:
    return get_state_dir(project_root) / "project.json"


def find_project_root(start: Path | str | None = None) -> Path | None:
    """Walk upward from start to locate the nearest initialized project root."""
    candidate = Path(start).expanduser() if start else Path.cwd()
    # If start points to a non-existent file (e.g., new write target), walk up existing parents
    probe = candidate
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    if probe.is_file():
        probe = probe.parent
    try:
        current = probe.resolve()
    except OSError:
        return None

    for directory in (current, *current.parents):
        meta = directory / brand.STATE_DIR / "project.json"
        if meta.is_file():
            return directory
    return None


def project_id_hash(project_root: Path) -> str:
    """Deterministic short SHA-256 hash identifying a workspace on this machine."""
    resolved = str(project_root.resolve())
    if os.name == "nt":
        resolved = resolved.lower()
    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:16]


def get_user_config_dir() -> Path:
    """Return user-private config directory outside the workspace."""
    override = os.environ.get(brand.env_var("HOME"))
    if override:
        base = Path(override).expanduser()
    else:
        base = Path.home() / brand.USER_CONFIG_DIR
    base.mkdir(parents=True, exist_ok=True)
    base = base.resolve()
    set_owner_only_permissions(base, is_dir=True)
    return base


def get_shadow_base_dir() -> Path:
    """Return OS-native local cache directory for Time Machine snapshots.

    Stored outside the workspace by default to avoid OneDrive (Windows) and
    iCloud (macOS) sync locks on shadow Git repositories.
    """
    override = os.environ.get(brand.env_var("SHADOW_DIR"))
    if override:
        base = Path(override).expanduser()
    elif sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            base = Path(local_app_data) / brand.APP_NAME / "shadows"
        else:
            base = get_user_config_dir() / "shadows"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Caches" / brand.APP_NAME / "shadows"
    else:
        xdg_cache = os.environ.get("XDG_CACHE_HOME")
        if xdg_cache:
            base = Path(xdg_cache).expanduser() / brand.APP_NAME / "shadows"
        else:
            base = Path.home() / ".cache" / brand.APP_NAME / "shadows"
    base.mkdir(parents=True, exist_ok=True)
    base = base.resolve()
    set_owner_only_permissions(base, is_dir=True)
    return base


def get_shadow_repo_dir(project_root: Path) -> Path:
    """Return isolated shadow Git directory for a specific project."""
    return get_shadow_base_dir() / project_id_hash(project_root) / "shadow.git"


def get_zip_snapshot_dir(project_root: Path) -> Path:
    """Return ZIP fallback snapshot directory for a specific project."""
    return get_shadow_base_dir() / project_id_hash(project_root) / "zip_snapshots"


def is_windows_store_python(exe_path: str) -> bool:
    """Detect the Windows Store alias stub that breaks subprocess invocations."""
    if os.name != "nt":
        return False
    lowered = exe_path.replace("/", "\\").lower()
    return "\\microsoft\\windowsapps\\python" in lowered


def resolve_real_python() -> str:
    """Return an absolute path to the active real Python interpreter without breaking POSIX venv symlinks."""
    exe = os.path.abspath(sys.executable)
    resolved = str(Path(sys.executable).resolve())
    if is_windows_store_python(exe) or is_windows_store_python(resolved):
        raise RuntimeError(
            "Active Python points to the Windows Store stub. "
            "Install Python from python.org or via `uv` and retry."
        )
    return exe

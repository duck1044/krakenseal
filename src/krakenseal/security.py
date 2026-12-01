"""Out-of-band HMAC signing, SHA-256 hashed one-time nonces, and file hashing.

Secrets live exclusively outside the workspace in the user-private config
directory. Active Gate UI nonces are stored ONLY as SHA-256 hashes on disk —
raw usable tokens are never written to disk, workspace files, or MCP outputs.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path
from typing import Any

from .paths import (
    atomic_write_json,
    file_lock,
    get_state_dir,
    get_user_config_dir,
    project_id_hash,
    read_json,
    set_owner_only_permissions,
    utc_now,
)


def canonical_json_bytes(data: Any) -> bytes:
    """Deterministic UTF-8 JSON serialization for cryptographic hashing/HMAC."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_json(data: Any) -> str:
    return sha256_bytes(canonical_json_bytes(data))


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _secrets_dir() -> Path:
    sdir = get_user_config_dir() / "secrets"
    sdir.mkdir(parents=True, exist_ok=True)
    set_owner_only_permissions(sdir, is_dir=True)
    return sdir


def _secrets_file(project_root: Path) -> Path:
    return _secrets_dir() / f"{project_id_hash(project_root)}.json"


def _secrets_lock_file(project_root: Path) -> Path:
    return _secrets_dir() / f"{project_id_hash(project_root)}.lock"


def _tickets_file(project_root: Path) -> Path:
    return _secrets_dir() / f"{project_id_hash(project_root)}_tickets.json"


def canonical_tool_args_hash(tool_args: dict[str, Any] | None) -> str:
    """Compute a deterministic SHA-256 hash of non-null MCP tool arguments."""
    cleaned = {
        str(k): v
        for k, v in (tool_args or {}).items()
        if v is not None and str(k) != "project_root"
    }
    return sha256_json(cleaned)


def issue_hook_ticket(
    project_root: Path,
    *,
    tool_suffix: str,
    tool_args: dict[str, Any] | None = None,
    conversation_id: str = "",
    protocol: str = "",
    model_name: str = "",
    transcript_path: str = "",
    ttl_seconds: float = 30.0,
) -> dict[str, Any]:
    """Issue a short-lived HMAC-signed Hook->MCP call ticket stored outside the workspace."""
    ensure_project_secret(project_root)
    with file_lock(_secrets_lock_file(project_root)):
        tpath = _tickets_file(project_root)
        raw_list = read_json(tpath, default=[])
        tickets: list[dict[str, Any]] = raw_list if isinstance(raw_list, list) else []
        now_ts = time.time()
        tickets = [
            t
            for t in tickets
            if isinstance(t, dict)
            and not t.get("used")
            and float(t.get("expires_at") or 0.0) >= now_ts
        ]

        body = {
            "ticket_id": f"hkt-{secrets.token_hex(8)}",
            "project_id": project_id_hash(project_root),
            "tool_suffix": tool_suffix.strip().lower(),
            "args_sha256": canonical_tool_args_hash(tool_args),
            "conversation_id": str(conversation_id or ""),
            "protocol": str(protocol or ""),
            "model_name": str(model_name or ""),
            "transcript_path": str(transcript_path or ""),
            "issued_at": now_ts,
            "expires_at": now_ts + max(2.0, float(ttl_seconds)),
        }
        sig = sign_payload(project_root, body)
        entry = {"payload": body, "hmac_sha256": sig, "used": False}
        tickets.append(entry)
        tickets = tickets[-64:]
        atomic_write_json(tpath, tickets, owner_only=True)
        return body


def consume_hook_ticket(
    project_root: Path,
    *,
    tool_suffix: str,
    tool_args: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Consume a single-use HMAC-signed Hook Call Ticket matching tool_suffix and args."""
    tpath = _tickets_file(project_root)
    if not tpath.exists():
        return None
    target_suffix = tool_suffix.strip().lower()
    expected_args_hash = canonical_tool_args_hash(tool_args)

    with file_lock(_secrets_lock_file(project_root)):
        raw_list = read_json(tpath, default=[])
        if not isinstance(raw_list, list):
            return None
        now_ts = time.time()
        alive: list[dict[str, Any]] = []
        exact_idx: int | None = None
        fallback_indices: list[int] = []

        for item in raw_list:
            if not isinstance(item, dict) or item.get("used"):
                continue
            payload = item.get("payload")
            sig = item.get("hmac_sha256")
            if not isinstance(payload, dict) or not isinstance(sig, str):
                continue
            if float(payload.get("expires_at") or 0.0) < now_ts:
                continue
            if payload.get("project_id") != project_id_hash(project_root):
                continue
            if not verify_payload(project_root, payload, sig):
                continue

            cur_idx = len(alive)
            alive.append(item)
            if payload.get("tool_suffix") == target_suffix:
                if exact_idx is None and payload.get("args_sha256") == expected_args_hash:
                    exact_idx = cur_idx
                elif now_ts - float(payload.get("issued_at") or 0.0) <= 5.0:
                    fallback_indices.append(cur_idx)

        chosen_idx = exact_idx
        if chosen_idx is None and len(fallback_indices) == 1:
            chosen_idx = fallback_indices[0]

        if chosen_idx is None:
            atomic_write_json(tpath, alive, owner_only=True)
            return None

        chosen = alive.pop(chosen_idx)
        atomic_write_json(tpath, alive, owner_only=True)
        result = dict(chosen["payload"])
        result["verified_by_hook"] = True
        return result


def _load_secret_record(project_root: Path) -> dict[str, Any]:
    path = _secrets_file(project_root)
    with file_lock(_secrets_lock_file(project_root)):
        data = read_json(path)
        if isinstance(data, dict) and data.get("hmac_key") and data.get("project_id"):
            # Clean up legacy plaintext latest_nonce field if present from v1.0.0
            if "latest_nonce" in data:
                data.pop("latest_nonce", None)
                _save_secret_record(project_root, data)
            return data
        record = {
            "project_id": project_id_hash(project_root),
            "project_root": str(project_root.resolve()),
            "hmac_key": secrets.token_hex(32),
            "created_at": utc_now(),
            "nonce_hashes": {},
        }
        atomic_write_json(path, record, owner_only=True)
        return record


def _save_secret_record(project_root: Path, record: dict[str, Any]) -> None:
    atomic_write_json(_secrets_file(project_root), record, owner_only=True)


def ensure_project_secret(project_root: Path) -> str:
    """Ensure a per-project HMAC key exists outside the workspace and return project_id."""
    record = _load_secret_record(project_root)
    return str(record["project_id"])


def get_secret_file_path(project_root: Path) -> Path:
    return _secrets_file(project_root)


def list_known_workspaces() -> list[Path]:
    """Return all initialized workspace roots registered in user-private secrets."""
    sdir = get_user_config_dir() / "secrets"
    if not sdir.is_dir():
        return []
    workspaces: list[Path] = []
    seen: set[str] = set()
    for path in sdir.glob("*.json"):
        if path.name.endswith("_tickets.json"):
            continue
        data = read_json(path)
        if not isinstance(data, dict):
            continue
        raw_root = data.get("project_root")
        if not isinstance(raw_root, str) or not raw_root.strip():
            continue
        try:
            resolved = Path(raw_root).resolve()
        except OSError:
            continue
        key = str(resolved).lower()
        if key not in seen and resolved.is_dir():
            seen.add(key)
            workspaces.append(resolved)
    return workspaces


def issue_nonce(
    project_root: Path,
    purpose: str,
    payload_hash: str,
    ttl_seconds: int = 1800,
) -> str:
    """Issue a single-use cryptographic nonce, persisting ONLY its SHA-256 hash on disk.

    Never pass the returned token into MCP responses, state files, or agent logs.
    """
    with file_lock(_secrets_lock_file(project_root)):
        record = _load_secret_record(project_root)
        # Remove any legacy plaintext nonces map from v1.0.0
        record.pop("nonces", None)
        record.pop("latest_nonce", None)

        nonce_hashes: dict[str, Any] = record.setdefault("nonce_hashes", {})
        now_ts = time.time()
        for key in list(nonce_hashes.keys()):
            entry = nonce_hashes[key]
            if entry.get("used") or float(entry.get("expires_at", 0)) < now_ts:
                del nonce_hashes[key]

        token = secrets.token_urlsafe(32)
        token_hash = sha256_text(token)
        nonce_hashes[token_hash] = {
            "purpose": purpose,
            "payload_hash": payload_hash,
            "created_at": utc_now(),
            "expires_at": now_ts + ttl_seconds,
            "used": False,
        }
        _save_secret_record(project_root, record)
        return token


def validate_nonce(
    project_root: Path,
    token: str,
    expected_purpose: str | None = None,
    expected_purposes: set[str] | frozenset[str] | tuple[str, ...] | None = None,
    expected_payload_hash: str | None = None,
    consume: bool = False,
) -> dict[str, Any] | None:
    """Validate a one-time approval nonce against its SHA-256 hash on disk (thread/process-safe)."""
    if not token or not isinstance(token, str):
        return None
    with file_lock(_secrets_lock_file(project_root)):
        record = _load_secret_record(project_root)
        nonce_hashes: dict[str, Any] = record.get("nonce_hashes", {})
        now_ts = time.time()
        candidate_hash = sha256_text(token)

        matched_key: str | None = None
        for stored_hash in nonce_hashes:
            if hmac.compare_digest(stored_hash, candidate_hash):
                matched_key = stored_hash
                break
        if matched_key is None:
            return None

        entry = nonce_hashes[matched_key]
        if entry.get("used"):
            return None
        if float(entry.get("expires_at", 0)) < now_ts:
            return None
        purpose = str(entry.get("purpose") or "")
        if expected_purpose and purpose != expected_purpose:
            return None
        if expected_purposes is not None and purpose not in expected_purposes:
            return None
        if expected_payload_hash is not None:
            stored_payload_hash = str(entry.get("payload_hash") or "")
            if not stored_payload_hash or not hmac.compare_digest(stored_payload_hash, str(expected_payload_hash)):
                return None

        result = dict(entry)
        if consume:
            entry["used"] = True
            entry["consumed_at"] = utc_now()
            _save_secret_record(project_root, record)
        return result


def get_or_refresh_active_nonce(
    project_root: Path,
    purpose: str,
    payload_hash: str,
) -> str:
    """Issue a fresh one-time nonce (raw nonces are never stored on disk)."""
    return issue_nonce(project_root, purpose=purpose, payload_hash=payload_hash)


def sign_payload(project_root: Path, payload: dict[str, Any]) -> str:
    """Create HMAC-SHA256 hex signature for payload using user-private secret."""
    record = _load_secret_record(project_root)
    key = bytes.fromhex(record["hmac_key"])
    return hmac.new(key, canonical_json_bytes(payload), hashlib.sha256).hexdigest()


def verify_payload(project_root: Path, payload: dict[str, Any], signature: str) -> bool:
    """Verify HMAC-SHA256 hex signature using constant-time comparison."""
    if not signature or not isinstance(signature, str):
        return False
    expected = sign_payload(project_root, payload)
    return hmac.compare_digest(expected, signature)


def save_signed_approval(project_root: Path, approval_body: dict[str, Any]) -> dict[str, Any]:
    """Sign and persist an approval decision under <STATE_DIR>/approvals/."""
    project_id = ensure_project_secret(project_root)
    body = dict(approval_body)
    body["project_id"] = project_id
    body.setdefault("timestamp", utc_now())
    approval_id = str(body.setdefault("approval_id", f"apr-{secrets.token_hex(6)}"))
    signature = sign_payload(project_root, body)
    envelope = {"payload": body, "hmac_sha256": signature}

    approvals_dir = get_state_dir(project_root) / "approvals"
    approvals_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_json(approvals_dir / f"{approval_id}.json", envelope)
    return envelope


def load_approval(project_root: Path, approval_id: str) -> dict[str, Any] | None:
    if not approval_id:
        return None
    path = get_state_dir(project_root) / "approvals" / f"{approval_id}.json"
    data = read_json(path)
    return data if isinstance(data, dict) else None


def verify_signed_approval(
    project_root: Path,
    envelope: dict[str, Any] | None,
    expected_plan_sha256: str | None = None,
    expected_decision: str = "approved",
) -> tuple[bool, str]:
    """Cryptographically validate a persisted human approval envelope."""
    if not isinstance(envelope, dict):
        return False, "Missing approval record."
    payload = envelope.get("payload")
    signature = envelope.get("hmac_sha256")
    if not isinstance(payload, dict) or not isinstance(signature, str):
        return False, "Malformed approval record."
    if payload.get("project_id") != project_id_hash(project_root):
        return False, "Approval project_id does not match this workspace."
    if not verify_payload(project_root, payload, signature):
        return False, "Invalid HMAC signature on approval record (tampering detected)."
    if expected_decision and payload.get("decision") != expected_decision:
        return False, f"Approval decision is '{payload.get('decision')}', not '{expected_decision}'."
    if expected_plan_sha256 and payload.get("plan_sha256") != expected_plan_sha256:
        return False, "Approval plan_sha256 does not match the active plan."
    return True, "Valid signed human approval."

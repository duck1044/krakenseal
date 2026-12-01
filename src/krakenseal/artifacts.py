"""HMAC-SHA256 signed crew artifacts bound to plan_sha256, session identity, and Court receipts."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from .paths import atomic_write_json, get_state_dir, project_id_hash, read_json, utc_now
from .security import ensure_project_secret, sign_payload, verify_payload


def artifacts_dir(project_root: Path) -> Path:
    d = get_state_dir(project_root) / "artifacts"
    d.mkdir(parents=True, exist_ok=True)
    return d


def artifact_path(project_root: Path, artifact_id: str) -> Path:
    clean_id = "".join(ch for ch in str(artifact_id) if ch.isalnum() or ch in ("-", "_"))
    if not clean_id:
        raise ValueError("Invalid artifact_id.")
    return artifacts_dir(project_root) / f"{clean_id}.json"


def save_signed_artifact(
    project_root: Path,
    *,
    kind: str,
    role: str,
    plan_sha256: str,
    conversation_id: str = "",
    verified_by_hook: bool = False,
    court_sha256: str = "",
    body: dict[str, Any],
) -> dict[str, Any]:
    """Sign and persist a crew role artifact under <STATE_DIR>/artifacts/."""
    ensure_project_secret(project_root)
    artifact_id = f"art-{kind[:6]}-{secrets.token_hex(6)}"
    payload = {
        "artifact_id": artifact_id,
        "project_id": project_id_hash(project_root),
        "kind": kind,
        "role": role,
        "plan_sha256": str(plan_sha256 or ""),
        "court_sha256": str(court_sha256 or ""),
        "conversation_id": str(conversation_id or ""),
        "verified_by_hook": bool(verified_by_hook),
        "body": body,
        "created_at": utc_now(),
    }
    signature = sign_payload(project_root, payload)
    envelope = {"payload": payload, "hmac_sha256": signature}
    atomic_write_json(artifact_path(project_root, artifact_id), envelope)
    return envelope


def load_verified_artifact(
    project_root: Path,
    artifact_id: str,
    *,
    expected_plan_sha256: str | None = None,
    expected_kind: str | None = None,
    expected_court_sha256: str | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Load and cryptographically verify a crew artifact envelope."""
    if not artifact_id:
        return False, "Missing artifact_id.", None
    try:
        path = artifact_path(project_root, artifact_id)
    except ValueError as exc:
        return False, str(exc), None
    envelope = read_json(path)
    if not isinstance(envelope, dict):
        return False, f"Artifact '{artifact_id}' not found.", None
    payload = envelope.get("payload")
    signature = envelope.get("hmac_sha256")
    if not isinstance(payload, dict) or not isinstance(signature, str):
        return False, f"Malformed artifact '{artifact_id}'.", None
    if payload.get("project_id") != project_id_hash(project_root):
        return False, f"Artifact '{artifact_id}' belongs to a different project.", None
    if not verify_payload(project_root, payload, signature):
        return False, f"Invalid HMAC signature on artifact '{artifact_id}' (tampering detected).", None
    if expected_kind and payload.get("kind") != expected_kind:
        return False, f"Artifact '{artifact_id}' kind is '{payload.get('kind')}', expected '{expected_kind}'.", payload
    if expected_plan_sha256 and payload.get("plan_sha256") != expected_plan_sha256:
        return False, f"Artifact '{artifact_id}' does not match the active plan_sha256.", payload
    if expected_court_sha256 and payload.get("court_sha256") != expected_court_sha256:
        return (
            False,
            f"Artifact '{artifact_id}' belongs to an older Evidence Court run and is stale.",
            payload,
        )
    return True, "Valid signed artifact.", payload

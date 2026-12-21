"""Deterministic capability gate and hash-chained audit log."""

from __future__ import annotations

import hashlib
import json
import posixpath
from datetime import datetime, timezone
from pathlib import Path

from .manifest import SIGNATURE_NAME, build_manifest, canonical_json, manifest_digest
from .signing import signature_status


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _read_json(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return data


def load_manifest_lock(manifest_path: str | Path, lock_path: str | Path) -> tuple[dict, dict]:
    return _read_json(manifest_path), _read_json(lock_path)


def _host_match(host: str, rule: str) -> bool:
    rule = str(rule).strip().lower().rstrip(".")
    if rule == "*":
        return True
    if rule.startswith("*."):
        return host.endswith(rule[1:]) and host != rule[2:]
    return host == rule


def _path_within(path: str, declared: str) -> bool:
    declared = posixpath.normpath(str(declared))
    allowed = declared if declared == "/" else declared.rstrip("/")
    return path == allowed or path.startswith(allowed + "/")


def evaluate(manifest: dict, lock: dict, request: object,
             skill_dir: str | Path | None = None,
             require_signature: bool = False,
             signature_path: str | Path | None = None,
             public_key: str | Path | None = None) -> dict:
    """Return a deterministic allow/deny decision for one capability request."""
    def deny(reason: str) -> dict:
        return {"allow": False, "reason": reason, "skill": manifest.get("skill", {}).get("name"),
                "action": request.get("action") if isinstance(request, dict) else None,
                "request": request, "manifest_sha256": lock.get("manifest_sha256")}

    if manifest_digest(manifest) != lock.get("manifest_sha256"):
        return deny("manifest_lock_mismatch")
    if manifest.get("content_hash") != lock.get("content_hash"):
        return deny("manifest_content_mismatch")
    skill_name = manifest.get("skill", {}).get("name")
    if lock.get("skill") != skill_name:
        return deny("skill_name_mismatch")
    if skill_dir is not None:
        try:
            current = build_manifest(Path(skill_dir))
        except ValueError:
            return deny("skill_dir_invalid")
        if current["content_hash"] != lock.get("content_hash"):
            return deny("skill_content_drift")
    if require_signature:
        if signature_path is not None:
            spath = Path(signature_path)
        elif skill_dir is not None:
            spath = Path(skill_dir) / SIGNATURE_NAME
        else:
            spath = None
        code = "signature_missing" if spath is None else signature_status(
            manifest, spath, public_key
        )
        if code:
            return deny(code)
    if not isinstance(request, dict):
        return deny("invalid_request")
    if "skill" in request and request.get("skill") != skill_name:
        return deny("request_skill_mismatch")

    action = str(request.get("action", "")).lower()
    caps = manifest.get("capabilities") if isinstance(manifest.get("capabilities"), dict) else {}
    allow = False
    reason = "undeclared_capability"

    if action == "network":
        host = str(request.get("host", "")).strip().lower().rstrip(".")
        if not host:
            reason = "missing_host"
        else:
            rules = caps.get("network_hosts") or []
            allow = any(_host_match(host, r) for r in rules if isinstance(r, str))
            reason = "declared_network_host" if allow else "undeclared_network_host"
    elif action == "filesystem":
        raw_path = str(request.get("path", "")).strip()
        if not raw_path:
            reason = "missing_path"
        else:
            norm = posixpath.normpath(raw_path)
            rules = caps.get("filesystem_paths") or []
            allow = any(_path_within(norm, r) for r in rules if isinstance(r, str))
            reason = "declared_filesystem_path" if allow else "undeclared_filesystem_path"
    elif action == "tool":
        tool = str(request.get("tool", "")).strip()
        allowed_tools = caps.get("tools") or []
        allow = bool(tool) and tool in allowed_tools
        reason = "declared_tool" if allow else "undeclared_tool"
    elif action == "script":
        raw_path = str(request.get("path", "")).strip()
        norm = posixpath.normpath(raw_path) if raw_path else ""
        scripts = [posixpath.normpath(str(s)) for s in (caps.get("scripts") or [])]
        allow = bool(norm) and norm in scripts
        reason = "declared_script" if allow else "undeclared_script"
    elif action == "env":
        raw_name = request.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            reason = "missing_env"
        else:
            name = raw_name.strip()
            env_vars = caps.get("env_vars")
            rules = env_vars if isinstance(env_vars, list) else []
            allow = name in [v for v in rules if isinstance(v, str)]
            reason = "declared_env_var" if allow else "undeclared_env_var"
    else:
        reason = "unknown_action"

    return {"allow": allow, "reason": reason, "skill": skill_name, "action": action,
            "request": request, "manifest_sha256": lock.get("manifest_sha256")}


def append_audit(audit_path: str | Path, record: dict) -> dict:
    path = Path(audit_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    prev = "GENESIS"
    if path.exists():
        lines = [line for line in path.read_text().splitlines() if line.strip()]
        if lines:
            try:
                prev = str(json.loads(lines[-1]).get("entry_hash", "GENESIS"))
            except ValueError:
                prev = "CORRUPT"
    body = {**record, "prev_hash": prev, "ts": utcnow()}
    entry_hash = "sha256:" + hashlib.sha256(canonical_json(body).encode()).hexdigest()
    entry = {**body, "entry_hash": entry_hash}
    with path.open("a", encoding="utf-8") as f:
        f.write(canonical_json(entry) + "\n")
    return entry


def _scan_audit(path: Path, limit: int | None = None) -> tuple[dict, list[dict]]:
    errors: list[str] = []
    recorded: list[dict] = []
    prev = "GENESIS"
    count = 0
    for i, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        count += 1
        try:
            entry = json.loads(line)
        except ValueError:
            errors.append(f"line {i}: invalid json")
            prev = "UNKNOWN"
            if limit is not None:
                recorded.append({"line": i, "entry": None, "verified": False})
            continue
        if not isinstance(entry, dict):
            errors.append(f"line {i}: not an object")
            prev = "UNKNOWN"
            if limit is not None:
                recorded.append({"line": i, "entry": None, "verified": False})
            continue
        recorded_hash = entry.get("entry_hash")
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        if entry.get("prev_hash") != prev:
            errors.append(f"line {i}: prev_hash mismatch")
        expected = "sha256:" + hashlib.sha256(canonical_json(body).encode()).hexdigest()
        if recorded_hash != expected:
            errors.append(f"line {i}: entry_hash mismatch")
        prev = str(recorded_hash or "UNKNOWN")
        if limit is not None:
            recorded.append({"line": i, "entry": entry, "verified": not errors})
    verification = {"ok": not errors, "entries": count, "errors": errors}
    return verification, recorded[-limit:] if limit else []


def verify_audit(audit_path: str | Path) -> dict:
    path = Path(audit_path)
    if not path.exists():
        return {"ok": False, "entries": 0, "errors": ["audit_missing"]}
    return _scan_audit(path)[0]


def tail_audit(audit_path: str | Path, limit: int) -> dict:
    verification, entries = _scan_audit(Path(audit_path), limit)
    return {"entries": entries, "verification": verification}

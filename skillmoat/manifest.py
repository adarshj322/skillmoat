"""Deterministic capability manifest and lockfile generation for agent skills."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

SCHEMA_VERSION = 1
MANIFEST_NAME = "skills.cap.json"
LOCK_NAME = "skills.lock.json"
SIGNATURE_NAME = "skills.cap.json.sig"
CAPABILITY_FIELDS = (
    "network_hosts", "filesystem_paths", "env_vars", "tools", "scripts",
)

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".mypy_cache",
    ".pytest_cache",
}
EXEC_EXTS = {".sh", ".bash", ".py", ".js", ".ts", ".mjs", ".cjs", ".ps1"}
TEXT_EXTS = {
    ".sh", ".bash", ".py", ".js", ".ts", ".mjs", ".cjs", ".ps1",
    ".md", ".json", ".toml", ".yaml", ".yml", ".txt", ".cfg", ".ini",
}
URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)")
PATH_RE = re.compile(
    r"(?<![\w:/])(?:~|/(?:etc|home|tmp|var|usr|opt|root|proc|dev|mnt|srv|bin|lib|run))"
    r"[A-Za-z0-9._/\-]*"
)
ENV_RE = re.compile(
    r"(?:\$\{([A-Za-z_][A-Za-z0-9_]*)\}"
    r"|\$([A-Z][A-Z0-9_]*)\b"
    r"|process\.env\.([A-Za-z_][A-Za-z0-9_]*)"
    r"|os\.environ(?:\.get)?\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"
    r"|env:([A-Z][A-Z0-9_]*))"
)


def canonical_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def manifest_digest(manifest: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(manifest).encode()).hexdigest()


def parse_frontmatter(text: str) -> tuple[dict, str]:
    """Parse the small YAML subset used by SKILL.md frontmatter."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        return {}, text
    data: dict = {}
    key = None
    for raw in lines[1:end]:
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.lstrip().startswith("- ") and key:
            val = line.lstrip()[2:].strip().strip("\"'")
            cur = data.get(key)
            if not isinstance(cur, list):
                cur = []
            cur.append(val)
            data[key] = cur
        elif ":" in line and not line.startswith((" ", "\t")):
            k, v = line.split(":", 1)
            key, v = k.strip(), v.strip()
            if not v:
                data[key] = ""
            elif v.startswith("[") and v.endswith("]"):
                data[key] = [x.strip().strip("\"'") for x in v[1:-1].split(",") if x.strip()]
            else:
                data[key] = v.strip("\"'")
    return data, "\n".join(lines[end + 1:])


def iter_skill_files(root: Path):
    """Yield (relative posix path, Path) for skill files, excluding generated artifacts."""
    root = Path(root)
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        rel = p.relative_to(root).as_posix()
        if p.name in (MANIFEST_NAME, LOCK_NAME, SIGNATURE_NAME):
            continue
        yield rel, p


def _extract_tools(root: Path) -> set[str]:
    md = root / "SKILL.md"
    if not md.exists():
        return set()
    fm, _ = parse_frontmatter(md.read_text(errors="replace"))
    raw = fm.get("allowed-tools") or fm.get("allowed_tools") or []
    items = raw if isinstance(raw, list) else re.split(r"[,\n]+", str(raw))
    tools: set[str] = set()
    for item in items:
        for tok in re.split(r"[,\s]+", str(item)):
            tok = tok.strip()
            if not tok:
                continue
            base = tok.split("(", 1)[0].strip()
            if base:
                tools.add(base)
    return tools


def extract_capabilities(root: Path) -> dict:
    root = Path(root)
    hosts: set[str] = set()
    paths: set[str] = set()
    envs: set[str] = set()
    scripts: set[str] = set()
    tools = _extract_tools(root)
    for rel, p in iter_skill_files(root):
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if len(data) > 2_000_000:
            data = data[:2_000_000]
        ext = p.suffix.lower()
        is_script = ext in EXEC_EXTS or data.startswith(b"#!")
        if is_script:
            scripts.add(rel)
        if ext not in TEXT_EXTS and p.name != "SKILL.md" and not data.startswith(b"#!"):
            continue
        text = data.decode("utf-8", errors="ignore")
        for m in URL_RE.finditer(text):
            host = m.group(1).rstrip(".").lower()
            if host:
                hosts.add(host)
        for m in PATH_RE.finditer(text):
            val = m.group(0).rstrip(".,;:'\"`")
            if len(val) > 1:
                paths.add(val)
        for m in ENV_RE.finditer(text):
            for group in m.groups():
                if group:
                    envs.add(group)
    return {
        "network_hosts": sorted(hosts),
        "filesystem_paths": sorted(paths),
        "env_vars": sorted(envs),
        "tools": sorted(tools),
        "scripts": sorted(scripts),
    }


def build_manifest(root: Path) -> dict:
    root = Path(root)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    files = []
    digest = hashlib.sha256()
    for rel, p in iter_skill_files(root):
        data = p.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        files.append({"path": rel, "sha256": sha, "size": len(data)})
        digest.update(f"{rel}\0{sha}\n".encode())
    fm: dict = {}
    md = root / "SKILL.md"
    if md.exists():
        fm, _ = parse_frontmatter(md.read_text(errors="replace"))
    return {
        "schema_version": SCHEMA_VERSION,
        "skill": {
            "name": str(fm.get("name") or root.name),
            "description": str(fm.get("description") or ""),
        },
        "content_hash": "sha256:" + digest.hexdigest(),
        "files": files,
        "capabilities": extract_capabilities(root),
    }


def write_manifest(root: Path, out_path: Path | str | None = None) -> tuple[dict, Path]:
    root = Path(root)
    manifest = build_manifest(root)
    out = Path(out_path) if out_path else root / MANIFEST_NAME
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest, out


def create_lock(root: Path, manifest_path: Path | str | None = None,
                lock_path: Path | str | None = None) -> tuple[dict, dict, Path, Path]:
    root = Path(root)
    manifest, mpath = write_manifest(root, manifest_path or root / MANIFEST_NAME)
    lpath = Path(lock_path) if lock_path else root / LOCK_NAME
    lock = {
        "schema_version": SCHEMA_VERSION,
        "skill": manifest["skill"]["name"],
        "content_hash": manifest["content_hash"],
        "manifest_sha256": manifest_digest(manifest),
        "capabilities_digest": "sha256:" + hashlib.sha256(
            canonical_json(manifest["capabilities"]).encode()
        ).hexdigest(),
    }
    lpath.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    return manifest, lock, mpath, lpath


def _capability_sets(manifest: dict) -> dict[str, set[str]]:
    caps = manifest.get("capabilities", {})
    if not isinstance(caps, dict):
        raise ValueError("capabilities: expected a JSON object")
    result: dict[str, set[str]] = {}
    for field in CAPABILITY_FIELDS:
        raw = caps.get(field, [])
        if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
            raise ValueError(f"capabilities.{field}: expected a list of strings")
        result[field] = set(raw)
    return result


def diff_manifests(old: dict, new: dict) -> dict:
    old_caps, new_caps = _capability_sets(old), _capability_sets(new)
    return {
        "added": {f: sorted(new_caps[f] - old_caps[f]) for f in CAPABILITY_FIELDS},
        "removed": {f: sorted(old_caps[f] - new_caps[f]) for f in CAPABILITY_FIELDS},
    }


def _read_json(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def verify(root: Path, manifest_path: Path | str | None = None,
           lock_path: Path | str | None = None, *,
           require_signature: bool = False,
           signature_path: Path | str | None = None,
           public_key: Path | str | None = None) -> dict:
    root = Path(root)
    mpath = Path(manifest_path) if manifest_path else root / MANIFEST_NAME
    lpath = Path(lock_path) if lock_path else root / LOCK_NAME
    drift: list[str] = []
    if not mpath.exists():
        drift.append("manifest_missing")
    if not lpath.exists():
        drift.append("lock_missing")
    if drift:
        return {"ok": False, "drift": drift, "skill": root.name}
    manifest = _read_json(mpath)
    lock = _read_json(lpath)
    if manifest is None:
        drift.append("manifest_invalid")
    if lock is None:
        drift.append("lock_invalid")
    if drift:
        return {"ok": False, "drift": drift, "skill": root.name}
    current = build_manifest(root)
    md = manifest_digest(manifest)
    if current["content_hash"] != lock.get("content_hash"):
        drift.append("content_changed")
    if manifest.get("content_hash") != lock.get("content_hash"):
        drift.append("manifest_content_mismatch")
    if md != lock.get("manifest_sha256"):
        drift.append("manifest_tampered")
    if manifest.get("skill", {}).get("name") != lock.get("skill"):
        drift.append("skill_name_mismatch")
    if require_signature:
        from .signing import signature_status
        spath = Path(signature_path) if signature_path else root / SIGNATURE_NAME
        code = signature_status(manifest, spath, public_key)
        if code:
            drift.append(code)
    return {
        "ok": not drift,
        "drift": drift,
        "skill": current["skill"]["name"],
        "content_hash": current["content_hash"],
        "locked_content_hash": lock.get("content_hash"),
        "manifest_sha256": md,
        "locked_manifest_sha256": lock.get("manifest_sha256"),
    }

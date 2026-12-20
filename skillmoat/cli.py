"""Command-line interface for SkillMoat."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .gate import append_audit, evaluate, load_manifest_lock, verify_audit
from .manifest import (
    LOCK_NAME,
    MANIFEST_NAME,
    create_lock,
    diff_manifests,
    manifest_digest,
    verify,
    write_manifest,
)
from .mcp_server import run_stdio


def _emit(obj: object) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def cmd_manifest(args: argparse.Namespace) -> int:
    try:
        manifest, path = write_manifest(Path(args.skill_dir), args.out)
    except (OSError, ValueError) as e:
        print(f"skillmoat: {e}", file=sys.stderr)
        return 1
    _emit({"manifest_path": str(path), "content_hash": manifest["content_hash"],
           "manifest_sha256": manifest_digest(manifest), "skill": manifest["skill"],
           "capabilities": manifest["capabilities"], "files": len(manifest["files"])})
    return 0


def cmd_lock(args: argparse.Namespace) -> int:
    try:
        manifest, lock, mpath, lpath = create_lock(Path(args.skill_dir))
    except (OSError, ValueError) as e:
        print(f"skillmoat: {e}", file=sys.stderr)
        return 1
    _emit({"manifest_path": str(mpath), "lock_path": str(lpath),
           "content_hash": lock["content_hash"], "manifest_sha256": lock["manifest_sha256"],
           "skill": manifest["skill"]["name"], "capabilities": manifest["capabilities"]})
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    result = verify(Path(args.skill_dir))
    _emit(result)
    return 0 if result.get("ok") else 1


def _read_manifest_file(path: str) -> dict:
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return data


def cmd_diff(args: argparse.Namespace) -> int:
    try:
        old = _read_manifest_file(args.old_manifest)
        new = _read_manifest_file(args.new_manifest)
        result = diff_manifests(old, new)
    except (OSError, ValueError) as e:
        print(f"skillmoat: {e}", file=sys.stderr)
        return 1
    _emit(result)
    return 1 if any(result["added"].values()) else 0


def cmd_gate(args: argparse.Namespace) -> int:
    skill_dir = Path(args.skill_dir) if args.skill_dir else None
    manifest_path = Path(args.manifest) if args.manifest else (
        skill_dir / MANIFEST_NAME if skill_dir else None
    )
    lock_path = Path(args.lock) if args.lock else (
        skill_dir / LOCK_NAME if skill_dir else None
    )
    if manifest_path is None or lock_path is None:
        print("skillmoat: --skill-dir or --manifest and --lock required", file=sys.stderr)
        return 1
    raw = args.request if args.request not in (None, "-") else sys.stdin.read()
    try:
        request = json.loads(raw)
        manifest, lock = load_manifest_lock(manifest_path, lock_path)
    except (OSError, ValueError) as e:
        print(f"skillmoat: {e}", file=sys.stderr)
        return 1
    decision = evaluate(manifest, lock, request, skill_dir=skill_dir)
    if args.audit:
        entry = append_audit(Path(args.audit), {"tool": "skillmoat_gate", "decision": decision})
        decision["audit_entry_hash"] = entry["entry_hash"]
    _emit(decision)
    return 0 if decision.get("allow") else 2


def cmd_audit_verify(args: argparse.Namespace) -> int:
    result = verify_audit(Path(args.audit_path))
    _emit(result)
    return 0 if result.get("ok") else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="skillmoat", description=__doc__)
    p.add_argument("--version", action="version", version=f"skillmoat {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    m = sub.add_parser("manifest", help="generate a skill capability manifest")
    m.add_argument("skill_dir")
    m.add_argument("--out")
    m.set_defaults(fn=cmd_manifest)

    l = sub.add_parser("lock", help="generate manifest and hash-pinned lockfile")
    l.add_argument("skill_dir")
    l.set_defaults(fn=cmd_lock)

    v = sub.add_parser("verify", help="verify manifest, lockfile and current files")
    v.add_argument("skill_dir")
    v.set_defaults(fn=cmd_verify)

    d = sub.add_parser("diff", help="diff capabilities between two manifests")
    d.add_argument("old_manifest")
    d.add_argument("new_manifest")
    d.set_defaults(fn=cmd_diff)

    g = sub.add_parser("gate", help="evaluate a deterministic capability request")
    g.add_argument("--skill-dir")
    g.add_argument("--manifest")
    g.add_argument("--lock")
    g.add_argument("--request", help="JSON request string, or - for stdin")
    g.add_argument("--audit", help="append decision to hash-chained JSONL audit log")
    g.set_defaults(fn=cmd_gate)

    av = sub.add_parser("audit-verify", help="verify a hash-chained audit log")
    av.add_argument("audit_path")
    av.set_defaults(fn=cmd_audit_verify)

    s = sub.add_parser("mcp", help="run the stdio MCP server")
    s.set_defaults(fn=lambda _args: run_stdio())
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.fn(args))


if __name__ == "__main__":
    raise SystemExit(main())

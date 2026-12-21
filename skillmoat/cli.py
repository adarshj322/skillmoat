"""Command-line interface for SkillMoat."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from . import __version__
from .gate import append_audit, evaluate, load_manifest_lock, tail_audit, verify_audit
from .hook import map_hook_request
from .manifest import (
    CAPABILITY_FIELDS,
    LOCK_NAME,
    MANIFEST_NAME,
    SIGNATURE_NAME,
    _capability_sets,
    create_lock,
    diff_manifests,
    manifest_digest,
    verify,
    write_manifest,
)
from .mcp_server import run_stdio
from .signing import write_signature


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
    try:
        result = verify(
            Path(args.skill_dir),
            require_signature=args.require_signature,
            public_key=args.public_key,
        )
    except (OSError, ValueError) as e:
        print(f"skillmoat: {e}", file=sys.stderr)
        return 1
    _emit(result)
    return 0 if result.get("ok") else 1


def cmd_sign(args: argparse.Namespace) -> int:
    skill_dir = Path(args.skill_dir)
    try:
        if not skill_dir.is_dir():
            raise ValueError(f"not a directory: {skill_dir}")
        manifest = _read_manifest_file(str(skill_dir / MANIFEST_NAME))
        skill = manifest.get("skill")
        if not isinstance(skill, dict) or not isinstance(skill.get("name"), str):
            raise ValueError("manifest_invalid: skill.name missing")
        artifact, path = write_signature(
            manifest, Path(args.key).read_text(), skill_dir / SIGNATURE_NAME
        )
    except (OSError, ValueError) as e:
        print(f"skillmoat: {e}", file=sys.stderr)
        return 1
    _emit({
        "signature_path": str(path),
        "skill": skill["name"],
        "algorithm": artifact["algorithm"],
        "manifest_sha256": artifact["manifest_sha256"],
        "public_key": artifact["public_key"],
    })
    return 0


def _read_manifest_file(path: str) -> dict:
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return data


def _md_text(value: str) -> str:
    cleaned = "".join(
        " " if ord(ch) < 32 or 127 <= ord(ch) <= 159 or ch.isspace() else ch
        for ch in value
    )
    cleaned = re.sub(r" +", " ", cleaned).strip()
    if not cleaned:
        return "_None._"
    return cleaned.translate(str.maketrans({
        "&": "&amp;", "\\": "&#92;", "`": "&#96;", "<": "&lt;", ">": "&gt;",
        "#": "&#35;", "*": "&#42;", "_": "&#95;", "[": "&#91;", "]": "&#93;",
        "|": "&#124;",
    }))


def _render_report(manifest: dict) -> str:
    skill = manifest.get("skill")
    if not isinstance(skill, dict):
        raise ValueError("manifest.skill: expected a JSON object")
    name = skill.get("name")
    if not isinstance(name, str):
        raise ValueError("manifest.skill.name: expected a string")
    description = skill.get("description")
    if not isinstance(description, str):
        raise ValueError("manifest.skill.description: expected a string")
    files = manifest.get("files")
    if not isinstance(files, list):
        raise ValueError("manifest.files: expected a list")
    content_hash = manifest.get("content_hash")
    if not isinstance(content_hash, str):
        raise ValueError("manifest.content_hash: expected a string")
    caps = _capability_sets(manifest)
    lines = [
        "# SkillMoat capability report",
        "",
        "> Manifest-only summary from `skills.cap.json`: the lockfile and skill files were not verified.",
        "",
        "## Skill",
        "",
        f"- **Name:** {_md_text(name)}",
        f"- **Description:** {_md_text(description)}",
        f"- **Files:** {len(files)}",
        f"- **Content hash:** {_md_text(content_hash)}",
        "",
        "## Capabilities",
    ]
    for field in CAPABILITY_FIELDS:
        lines.extend(["", f"### {field}", ""])
        seen: set[str] = set()
        items = []
        for value in sorted(caps[field]):
            text = _md_text(value)
            if text not in seen:
                seen.add(text)
                items.append(text)
        if items:
            lines.extend(f"- {item}" for item in items)
        else:
            lines.append("_None._")
    return "\n".join(lines)


_HOOK_CONFIG_NOTES = "Gate exit codes: 0 = allow, 2 = deny, 1 = usage/error."


def _hook_config_payload(harness: str) -> dict:
    if harness == "opencode":
        snippet = json.dumps({
            "$schema": "https://opencode.ai/config.json",
            "mcp": {
                "servers": {
                    "skillmoat": {
                        "type": "local",
                        "command": ["skillmoat", "mcp"],
                    }
                }
            },
        }, indent=2, sort_keys=True)
        notes = (
            "Example only, not an automatic adapter: merge into opencode.json. "
            "No placeholder paths; uses skillmoat from PATH. " + _HOOK_CONFIG_NOTES
        )
    elif harness == "claude-code":
        command = (
            "skillmoat gate --skill-dir /path/to/skill "
            "--request '{\"action\":\"tool\",\"tool\":\"Bash\"}'"
        )
        snippet = json.dumps({
            "hooks": {
                "PreToolUse": [{
                    "matcher": "Bash",
                    "hooks": [{"type": "command", "command": command}],
                }]
            }
        }, indent=2, sort_keys=True)
        notes = (
            "Example only, not an automatic adapter: merge into Claude Code settings. "
            "Replace /path/to/skill with the locked skill directory; optionally add "
            "--audit /path/to/audit.jsonl to append decisions to a hash-chained log. "
            + _HOOK_CONFIG_NOTES + " Claude Code PreToolUse blocks on exit 2."
        )
    elif harness == "codex":
        snippet = "[mcp_servers.skillmoat]\ncommand = \"skillmoat\"\nargs = [\"mcp\"]\n"
        notes = (
            "Example only, not an automatic adapter: merge into ~/.codex/config.toml "
            "or .codex/config.toml. No placeholder paths; uses skillmoat from PATH. "
            + _HOOK_CONFIG_NOTES
        )
    else:
        raise ValueError(f"unsupported harness: {harness}")
    return {"harness": harness, "snippet": snippet, "notes": notes}


def cmd_hook_config(args: argparse.Namespace) -> int:
    try:
        payload = _hook_config_payload(args.harness)
    except ValueError as e:
        print(f"skillmoat: {e}", file=sys.stderr)
        return 1
    _emit(payload)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    try:
        manifest = _read_manifest_file(
            str(Path(args.skill_dir) / MANIFEST_NAME)
        )
        report = _render_report(manifest)
    except (OSError, ValueError) as e:
        print(f"skillmoat: {e}", file=sys.stderr)
        return 1
    print(report)
    return 0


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
    decision = evaluate(
        manifest, lock, request, skill_dir=skill_dir,
        require_signature=args.require_signature,
        signature_path=Path(str(manifest_path) + ".sig"),
        public_key=args.public_key,
    )
    if args.audit:
        entry = append_audit(Path(args.audit), {"tool": "skillmoat_gate", "decision": decision})
        decision["audit_entry_hash"] = entry["entry_hash"]
    _emit(decision)
    return 0 if decision.get("allow") else 2


def cmd_gate_hook(args: argparse.Namespace) -> int:
    if args.harness != "claude-code":
        print(f"skillmoat: unsupported harness: {args.harness}", file=sys.stderr)
        return 1
    if not args.skill_dir:
        print("skillmoat: --skill-dir required", file=sys.stderr)
        return 1
    try:
        try:
            payload = json.loads(sys.stdin.read())
        except (OSError, ValueError):
            print("skillmoat: invalid_hook_input", file=sys.stderr)
            return 2
        if not isinstance(payload, dict):
            print("skillmoat: invalid_hook_input", file=sys.stderr)
            return 2
        tool_name = payload.get("tool_name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            print("skillmoat: invalid_hook_input", file=sys.stderr)
            return 2
        if "tool_input" in payload and not isinstance(payload["tool_input"], dict):
            print("skillmoat: invalid_hook_input", file=sys.stderr)
            return 2
        skill_dir = Path(args.skill_dir)
        manifest, lock = load_manifest_lock(skill_dir / MANIFEST_NAME, skill_dir / LOCK_NAME)
        signature_path = skill_dir / SIGNATURE_NAME
        for request in map_hook_request(payload):
            decision = evaluate(
                manifest, lock, request, skill_dir=skill_dir,
                require_signature=args.require_signature,
                signature_path=signature_path,
                public_key=args.public_key,
            )
            if not decision.get("allow"):
                print(f"skillmoat: {decision.get('reason')}", file=sys.stderr)
                return 2
    except (OSError, ValueError) as e:
        print(f"skillmoat: {e}", file=sys.stderr)
        return 2
    except (AttributeError, KeyError, TypeError):
        print("skillmoat: invalid_manifest", file=sys.stderr)
        return 2
    return 0


def cmd_audit_verify(args: argparse.Namespace) -> int:
    result = verify_audit(Path(args.audit_path))
    _emit(result)
    return 0 if result.get("ok") else 1


def cmd_audit_tail(args: argparse.Namespace) -> int:
    try:
        limit = int(args.limit)
        if limit <= 0:
            raise ValueError(f"invalid --limit: {args.limit} (expected a positive integer)")
        result = tail_audit(Path(args.audit_path), limit)
    except (OSError, ValueError) as e:
        print(f"skillmoat: {e}", file=sys.stderr)
        return 1
    _emit(result)
    return 0 if result["verification"].get("ok") else 1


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

    sgn = sub.add_parser("sign", help="write a detached Ed25519 manifest signature")
    sgn.add_argument("skill_dir")
    sgn.add_argument("--key", required=True, help="path to 64-hex-character Ed25519 seed")
    sgn.set_defaults(fn=cmd_sign)

    v = sub.add_parser("verify", help="verify manifest, lockfile and current files")
    v.add_argument("skill_dir")
    v.add_argument("--require-signature", action="store_true")
    v.add_argument("--public-key", help="path to 64-hex-character Ed25519 public key to pin")
    v.set_defaults(fn=cmd_verify)

    d = sub.add_parser("diff", help="diff capabilities between two manifests")
    d.add_argument("old_manifest")
    d.add_argument("new_manifest")
    d.set_defaults(fn=cmd_diff)

    r = sub.add_parser("report", help="print a Markdown summary of a skill manifest")
    r.add_argument("skill_dir")
    r.set_defaults(fn=cmd_report)

    hc = sub.add_parser("hook-config", help="print example harness hook/MCP configuration")
    hc.add_argument("--harness", required=True)
    hc.set_defaults(fn=cmd_hook_config)

    gh = sub.add_parser("gate-hook", help="evaluate a Claude Code PreToolUse hook payload from stdin")
    gh.add_argument("--harness", required=True)
    gh.add_argument("--skill-dir")
    gh.add_argument("--require-signature", action="store_true")
    gh.add_argument("--public-key", help="path to 64-hex-character Ed25519 public key to pin")
    gh.set_defaults(fn=cmd_gate_hook)

    g = sub.add_parser("gate", help="evaluate a deterministic capability request")
    g.add_argument("--skill-dir")
    g.add_argument("--manifest")
    g.add_argument("--lock")
    g.add_argument("--request", help="JSON request string, or - for stdin")
    g.add_argument("--audit", help="append decision to hash-chained JSONL audit log")
    g.add_argument("--require-signature", action="store_true")
    g.add_argument("--public-key", help="path to 64-hex-character Ed25519 public key to pin")
    g.set_defaults(fn=cmd_gate)

    av = sub.add_parser("audit-verify", help="verify a hash-chained audit log")
    av.add_argument("audit_path")
    av.set_defaults(fn=cmd_audit_verify)

    at = sub.add_parser("audit-tail", help="print the last N audit decisions with verification status")
    at.add_argument("audit_path")
    at.add_argument("--limit", required=True)
    at.set_defaults(fn=cmd_audit_tail)

    s = sub.add_parser("mcp", help="run the stdio MCP server")
    s.set_defaults(fn=lambda _args: run_stdio())
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.fn(args))


if __name__ == "__main__":
    raise SystemExit(main())

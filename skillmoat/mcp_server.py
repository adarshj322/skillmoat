"""Minimal stdio MCP server exposing SkillMoat tools to agent harnesses."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import __version__
from .gate import append_audit, evaluate, load_manifest_lock
from .manifest import MANIFEST_NAME, LOCK_NAME, build_manifest, manifest_digest, write_manifest, verify

TOOLS = [
    {
        "name": "skillmoat_manifest",
        "description": "Generate a capability manifest for a local agent skill directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "skill_dir": {"type": "string", "description": "Path to the skill directory"},
                "out": {"type": "string", "description": "Optional manifest output path"},
            },
            "required": ["skill_dir"],
        },
    },
    {
        "name": "skillmoat_verify",
        "description": "Verify a skill's manifest, lockfile and current files against drift.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "skill_dir": {"type": "string"},
                "require_signature": {"type": "boolean"},
                "public_key": {"type": "string"},
            },
            "required": ["skill_dir"],
        },
    },
    {
        "name": "skillmoat_gate",
        "description": "Evaluate a deterministic allow/deny capability request for a locked skill.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "skill_dir": {"type": "string"},
                "manifest": {"type": "string"},
                "lock": {"type": "string"},
                "request": {"type": "object"},
                "audit": {"type": "string"},
                "require_signature": {"type": "boolean"},
                "public_key": {"type": "string"},
            },
            "required": ["request"],
        },
    },
]


def _text_result(obj: object, is_error: bool = False) -> dict:
    return {
        "content": [{"type": "text", "text": json.dumps(obj, indent=2, sort_keys=True)}],
        "isError": is_error,
    }


def call_tool(name: str, arguments: dict) -> dict:
    try:
        if name == "skillmoat_manifest":
            skill_dir = Path(str(arguments.get("skill_dir", "")))
            out = arguments.get("out")
            manifest, path = write_manifest(skill_dir, out)
            return _text_result({
                "manifest_path": str(path),
                "content_hash": manifest["content_hash"],
                "manifest_sha256": manifest_digest(manifest),
                "skill": manifest["skill"],
                "capabilities": manifest["capabilities"],
                "files": len(manifest["files"]),
            })
        if name == "skillmoat_verify":
            return _text_result(verify(
                Path(str(arguments.get("skill_dir", ""))),
                require_signature=bool(arguments.get("require_signature", False)),
                public_key=arguments.get("public_key"),
            ))
        if name == "skillmoat_gate":
            request = arguments.get("request")
            if not isinstance(request, dict):
                return _text_result({"error": "request must be an object"}, True)
            skill_dir = arguments.get("skill_dir")
            manifest_path = arguments.get("manifest") or (str(Path(skill_dir) / MANIFEST_NAME) if skill_dir else "")
            lock_path = arguments.get("lock") or (str(Path(skill_dir) / LOCK_NAME) if skill_dir else "")
            if not manifest_path or not lock_path:
                return _text_result({"error": "skill_dir or manifest+lock paths required"}, True)
            manifest, lock = load_manifest_lock(manifest_path, lock_path)
            decision = evaluate(
                manifest, lock, request, skill_dir=skill_dir,
                require_signature=bool(arguments.get("require_signature", False)),
                signature_path=Path(str(manifest_path) + ".sig"),
                public_key=arguments.get("public_key"),
            )
            audit_path = arguments.get("audit")
            if audit_path:
                entry = append_audit(str(audit_path), {"tool": "skillmoat_gate", "decision": decision})
                decision["audit_entry_hash"] = entry["entry_hash"]
            return _text_result(decision)
        return _text_result({"error": f"unknown tool: {name}"}, True)
    except Exception as e:  # keep tool errors inside MCP responses
        return _text_result({"error": f"{type(e).__name__}: {e}"}, True)


def handle_message(message: object) -> dict | None:
    if not isinstance(message, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    mid = message.get("id")
    method = message.get("method")
    if method == "initialize":
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        result = {
            "protocolVersion": params.get("protocolVersion") or "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "skillmoat", "version": __version__},
        }
    elif method == "notifications/initialized":
        return None
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        result = call_tool(str(params.get("name", "")), params.get("arguments") or {})
    else:
        if mid is None:
            return None
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601, "message": f"Method not found: {method}"}}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def run_stdio(in_stream=None, out_stream=None) -> int:
    inp = in_stream or sys.stdin
    out = out_stream or sys.stdout
    for line in inp:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except ValueError:
            response = {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32700, "message": "Parse error"}}
        else:
            response = handle_message(message)
        if response is not None:
            out.write(json.dumps(response, separators=(",", ":")) + "\n")
            out.flush()
    return 0

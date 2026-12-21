"""Pure mapping from Claude Code PreToolUse payloads to gate requests."""

from __future__ import annotations

from urllib.parse import urlparse

_PATH_FIELDS = {
    "Read": "file_path",
    "Write": "file_path",
    "Edit": "file_path",
    "MultiEdit": "file_path",
    "NotebookEdit": "notebook_path",
}


def _host(url: object) -> str:
    if not isinstance(url, str):
        return ""
    try:
        parsed = urlparse(url.strip())
        if parsed.scheme.lower() not in ("http", "https"):
            return ""
        return (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def map_hook_request(payload: dict) -> list[dict]:
    """Return ordered gate requests: the declared-tool check, then its capability."""
    tool = payload["tool_name"].strip()
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}
    requests = [{"action": "tool", "tool": tool}]
    if tool == "WebFetch":
        requests.append({"action": "network", "host": _host(tool_input.get("url"))})
    elif tool in _PATH_FIELDS:
        raw = tool_input.get(_PATH_FIELDS[tool])
        path = raw.strip() if isinstance(raw, str) else ""
        requests.append({"action": "filesystem", "path": path})
    return requests

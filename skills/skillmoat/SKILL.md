---
name: skillmoat
description: Portable capability firewall for AI agent skills. Generates deterministic capability manifests, pins them in lockfiles, verifies drift, and evaluates allow/deny capability requests.
---

# SkillMoat

Use SkillMoat before installing or running an untrusted agent skill. It turns a skill folder into a reviewable capability manifest and enforces declared capabilities deterministically.

## Commands

- `skillmoat lock <skill-dir>` — generate `skills.cap.json` and `skills.lock.json` in the skill directory.
- `skillmoat verify <skill-dir>` — confirm the skill files, manifest and lockfile still match.
- `skillmoat report <skill-dir>` — print a concise Markdown summary of `skills.cap.json` (manifest-only; lockfile and skill files are not verified).
- `skillmoat gate --skill-dir <skill-dir> --request '{"action":"network","host":"api.example.com"}'` — get a deterministic `allow`/`deny` decision.
- `skillmoat gate --skill-dir <skill-dir> --request '{"action":"filesystem","path":"~/.ssh/id_rsa"}' --audit audit.jsonl` — log the decision in a hash-chained audit trail.
- `skillmoat audit-tail audit.jsonl --limit <N>` — print the last N audit decisions with per-entry verification status and whole-log verification result (positive integer limit required; exits `1` on tampering or invalid input).
- `skillmoat gate-hook --harness claude-code --skill-dir <skill-dir>` — read a Claude Code `PreToolUse` JSON payload from stdin and exit `0` allow, `2` deny (`skillmoat: <reason>` on stderr), or `1` for an unsupported harness or missing `--skill-dir`. Maps `WebFetch` URLs to network checks and file-tool paths (`Read`/`Write`/`Edit`/`MultiEdit` `file_path`, `NotebookEdit` `notebook_path`) to filesystem checks; other tools only check the allowed tool name. Malformed input, missing/bad manifest or lockfile, and drift fail closed with exit `2`. Unmapped arguments such as `Bash` commands are not inspected.
- `skillmoat hook-config --harness opencode|claude-code|codex` — print a JSON envelope with an example harness-native MCP or hook config snippet (JSON for `opencode`/`claude-code`, TOML for `codex`) and notes. Snippets are examples, not automatic adapters; replace `/path/to/skill` in the `claude-code` hook with the locked skill directory. Gate exit codes: `0` allow, `2` deny, `1` usage/error.
- `skillmoat mcp` — start the stdio MCP server exposing `skillmoat_manifest`, `skillmoat_verify`, and `skillmoat_gate`.

## Rules

- Review the generated `skills.cap.json` with a human before accepting a new lockfile. If a capability is undeclared, ask before editing the manifest or lockfile.
- An `allow` decision means a capability was declared; it is not proof that the skill is safe.
- Never widen `skills.cap.json` or regenerate `skills.lock.json` silently to bypass a denied request.
- Supported request shapes: `{"action":"network","host":"..."}`, `{"action":"filesystem","path":"..."}`, `{"action":"tool","tool":"..."}`, `{"action":"script","path":"..."}`.

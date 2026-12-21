# SkillMoat

Portable capability firewall for AI agent skills.

SkillMoat turns an installed skill folder into a reviewable capability manifest, pins it in a hash-pinned lockfile, and answers capability requests with deterministic allow/deny decisions across OpenCode, Claude Code, and Codex.

## Why

Agent skills are ordinary folders with `SKILL.md` plus scripts and hooks. Once installed from a registry, they can reference network hosts, filesystem paths, environment variables, tools, and executable scripts. Static scanners are easy to bypass or disagree; SkillMoat starts from the capability contract instead:

1. **Manifest** — `skills.cap.json` lists files, content hashes, and extracted capabilities.
2. **Lock** — `skills.lock.json` pins the content hash and manifest digest.
3. **Verify** — detects changed files or a tampered manifest.
4. **Gate** — evaluates `network`, `filesystem`, `tool`, and `script` requests deny-by-default against the locked manifest, with an optional hash-chained JSONL audit log.

## Quickstart

Python 3.11+, standard library only.

```bash
# From the repo (or install with: pip install -e .)
python3 -m skillmoat lock path/to/my-skill
python3 -m skillmoat verify path/to/my-skill
python3 -m skillmoat gate --skill-dir path/to/my-skill \
  --request '{"action":"network","host":"api.example.com"}'
```

Gate exit codes: `0` = allow, `2` = deny, `1` = usage/error. Decisions print as JSON:

```json
{
  "allow": true,
  "reason": "declared_network_host",
  "skill": "demo-skill",
  "action": "network"
}
```

### Request shapes

| Action | Request |
|---|---|
| `network` | `{"action":"network","host":"api.example.com"}` |
| `filesystem` | `{"action":"filesystem","path":"~/.ssh/id_rsa"}` |
| `tool` | `{"action":"tool","tool":"Read"}` |
| `script` | `{"action":"script","path":"scripts/run.sh"}` |

Any `--skill-dir` drift — a modified script or edited manifest — denies the request with `skill_content_drift` or `manifest_lock_mismatch`.

### Diffing manifests

```bash
python3 -m skillmoat diff old/skills.cap.json new/skills.cap.json
```

Prints `{"added": {...}, "removed": {...}}` with sorted differences for each capability field (`network_hosts`, `filesystem_paths`, `env_vars`, `tools`, `scripts`). Exits `1` when any capability is added (the manifest widened), `0` otherwise. Invalid or missing manifests print `skillmoat: ...` to stderr and exit `1`.

### Capability reports

```bash
python3 -m skillmoat report path/to/my-skill
```

Prints a concise Markdown capability summary from `skills.cap.json` (name, description, file count, content hash, and all five capability fields, with empty fields shown explicitly). It is manifest-only: the lockfile and skill files are not verified. Invalid or missing manifests print `skillmoat: ...` to stderr and exit `1`.

### Harness hook configuration examples

```bash
python3 -m skillmoat hook-config --harness opencode
python3 -m skillmoat hook-config --harness claude-code
python3 -m skillmoat hook-config --harness codex
```

Prints a deterministic JSON envelope `{"harness", "snippet", "notes"}`. The snippet is a harness-native example: OpenCode JSON with a local MCP server, Claude Code JSON with a `PreToolUse` gate hook, or Codex TOML with an MCP server. Snippets are examples, not automatic adapters: merge them into your harness config and replace `/path/to/skill` in the Claude Code hook with the locked skill directory. Notes identify placeholder paths and restate gate exit codes (`0` allow, `2` deny, `1` usage/error). Unknown harnesses print `skillmoat: ...` to stderr and exit `1`.

### Claude Code `PreToolUse` gate hook

```bash
python3 -m skillmoat gate-hook --harness claude-code --skill-dir /path/to/my-skill < hook-input.json
```

Reads one Claude Code `PreToolUse` JSON object from stdin (`tool_name` plus optional `tool_input`) and exits `0` with empty output to allow, or `2` with one `skillmoat: <reason>` line on stderr to deny. Only `--harness claude-code` is supported; unsupported harnesses or a missing `--skill-dir` print `skillmoat: ...` and exit `1` without reading stdin. Malformed stdin (empty, invalid JSON, non-object, missing/blank `tool_name`, non-object `tool_input`) fails closed with exit `2` and `invalid_hook_input`.

Mapping: every call is checked against the manifest `tools` list (frontmatter `allowed-tools`). `WebFetch` also maps the hostname of an `http`/`https` `tool_input.url` to a `network` check; `Read`, `Write`, `Edit`, and `MultiEdit` map `tool_input.file_path` to a `filesystem` check; `NotebookEdit` maps `tool_input.notebook_path`. Missing or unusable mapped values deny as `missing_host` or `missing_path`. Other tools receive only the tool-name check. Checks run tool first, then capability; any denial exits `2`.

Fail-closed: missing, unreadable, or malformed `skills.cap.json`/`skills.lock.json`, manifest tampering, and skill content drift (`skill_content_drift`) exit `2` with a `skillmoat: ...` reason instead of gate's error exit `1`. Output is deterministic. Limits: only the mapped arguments above are inspected — `Bash` commands and other tool inputs are not; no Claude Code JSON permission response is emitted, only exit codes and stderr.

### Audit log tail

```bash
python3 -m skillmoat audit-tail audit.jsonl --limit 5
```

Prints one deterministic JSON object with `entries` and `verification`. `entries` contains the last N non-blank records in original log order, each shaped `{"line", "entry", "verified"}`: `line` is the 1-based physical line number, `entry` is the parsed record or `null` for malformed JSON/non-object lines, and `verified` is `true` only when the hash chain through that line is valid. `verification` matches `audit-verify` (`{"ok", "entries", "errors"}`). Exits `0` when the whole log verifies, `1` when verification fails, and `1` with `skillmoat: ...` on stderr for a missing/unreadable file or an invalid `--limit` (must be a positive integer).

## MCP server + Agent Skill

Run the stdio MCP server:

```bash
python3 -m skillmoat mcp
```

It exposes three tools: `skillmoat_manifest`, `skillmoat_verify`, `skillmoat_gate`. Point your harness's MCP configuration at `python3 -m skillmoat mcp` (or an installed `skillmoat mcp`). The repo also ships an Agent Skill at `skills/skillmoat/SKILL.md`.

## Limits

- SkillMoat is not a sandbox and does not intercept syscalls. It is a deterministic capability decision layer you can call from adapters and hooks.
- Capability extraction is deterministic regex/parser heuristics over `SKILL.md`, frontmatter `allowed-tools`, scripts, and text files; review the manifest before locking.
- `network` matching is exact host or `*.suffix` wildcard; a permitted domain can still carry exfiltration, and allowed-path checks are lexical (no symlink resolution).
- Author signatures and harness-native adapters/proxy are roadmap items. The manifest is content-addressed and the lockfile pins its digest; it is not a cryptographic signature yet.

## Development

```bash
python3 -m unittest discover -s tests -q
```

## License

MIT

# SkillMoat

Portable capability firewall for AI agent skills.

SkillMoat turns an installed skill folder into a reviewable capability manifest, pins it in a hash-pinned lockfile, and answers capability requests with deterministic allow/deny decisions across OpenCode, Claude Code, and Codex.

![SkillMoat demo: a declared network host is allowed; an undeclared host, a secret env var, and a post-lock script edit are all denied](marketing/demo.svg)

## Why

Agent skills are ordinary folders with `SKILL.md` plus scripts and hooks. Once installed from a registry, they can reference network hosts, filesystem paths, environment variables, tools, and executable scripts. Static scanners are easy to bypass or disagree; SkillMoat starts from the capability contract instead:

1. **Manifest** — `skills.cap.json` lists files, content hashes, and extracted capabilities.
2. **Lock** — `skills.lock.json` pins the content hash and manifest digest.
3. **Verify** — detects changed files or a tampered manifest.
4. **Gate** — evaluates `network`, `filesystem`, `tool`, `script`, and `env` requests deny-by-default against the locked manifest, with an optional hash-chained JSONL audit log.
5. **Sign** — optionally writes a detached Ed25519 signature over the manifest digest, verifiable in `verify` and `gate`.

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
| `env` | `{"action":"env","name":"API_TOKEN"}` |

Any `--skill-dir` drift — a modified script or edited manifest — denies the request with `skill_content_drift` or `manifest_lock_mismatch`.

### Manifest signing

```bash
python3 -m skillmoat sign path/to/my-skill --key private.key
python3 -m skillmoat verify path/to/my-skill --require-signature --public-key public.key
python3 -m skillmoat gate --skill-dir path/to/my-skill --require-signature \
  --public-key public.key --request '{"action":"tool","tool":"Read"}'
```

`sign` loads the existing `skills.cap.json`, signs its canonical manifest digest with Ed25519 (pure Python standard library, no dependencies), and writes only `skills.cap.json.sig`. It does not rewrite `skills.cap.json` or `skills.lock.json`, and the signature file is excluded from `content_hash` like the manifest and lockfile. `--key` is the path to a file containing a 64-hex-character (32-byte) Ed25519 private seed; whitespace is ignored. The artifact is sorted JSON with `schema_version` (`1`), `algorithm` (`ed25519`), `manifest_sha256`, `public_key`, and `signature` (hex), and repeated signing produces identical bytes. The private seed is never printed. `sign` exits `1` with one `skillmoat: ...` stderr line for a bad directory, missing/invalid manifest, or missing/unreadable/malformed key.

`verify --require-signature` checks `skills.cap.json.sig` against the manifest and adds `signature_missing`, `signature_invalid`, or `signature_mismatch` to `drift` (exit `1`) when it is missing, malformed, tampered, or does not match the manifest. `gate --require-signature` denies with the same reason code and exit `2` before capability evaluation. Without `--require-signature`, both commands behave exactly as before. `--public-key` is optional and points to a file containing the pinned 64-hex-character Ed25519 public key; when omitted, the artifact's embedded `public_key` is checked for self-consistency. With explicit `gate --manifest`/`--lock` paths, the signature path is `<manifest-path>.sig`.

The same options are enforced on both adapter paths: `gate-hook --require-signature [--public-key public.key]` checks `skills.cap.json.sig` in `--skill-dir` and fails closed on signature errors; the MCP tools `skillmoat_verify` and `skillmoat_gate` accept `require_signature` (boolean) and `public_key` (path string), with `skillmoat_gate` using `<manifest-path>.sig` when explicit `manifest`/`lock` paths are supplied.

Trust anchor limit: without a pinned `--public-key` (or MCP `public_key`), a signature proves consistency between the manifest and the signature artifact, not authorship — an attacker who can replace both files can re-sign with their own key. Pin `--public-key` out of band to authenticate the signer. The pure-Python Ed25519 implementation is not constant-time.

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
python3 -m skillmoat gate-hook --harness claude-code --skill-dir /path/to/my-skill \
  --require-signature --public-key public.key < hook-input.json
```

Reads one Claude Code `PreToolUse` JSON object from stdin (`tool_name` plus optional `tool_input`) and exits `0` with empty output to allow, or `2` with one `skillmoat: <reason>` line on stderr to deny. Only `--harness claude-code` is supported; unsupported harnesses or a missing `--skill-dir` print `skillmoat: ...` and exit `1` without reading stdin. `--require-signature` requires a valid `skills.cap.json.sig` in `--skill-dir` before capability checks; signature failures (`signature_missing`, `signature_invalid`, `signature_mismatch`) fail closed with exit `2`. `--public-key` pins the Ed25519 public key file; omit it and the embedded key is only self-consistency, not a trust anchor. Malformed stdin (empty, invalid JSON, non-object, missing/blank `tool_name`, non-object `tool_input`) fails closed with exit `2` and `invalid_hook_input`.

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

It exposes three tools: `skillmoat_manifest`, `skillmoat_verify`, `skillmoat_gate`. `skillmoat_verify` accepts optional `require_signature` (boolean) and `public_key` (pinned Ed25519 key file path), forwarding both to verification; signature problems appear as `ok: false` with the reason in `drift`. `skillmoat_gate` accepts the same optional `require_signature` and `public_key`; a signature denial is a normal decision payload (`allow: false`, `reason: signature_*`), not a tool error (`isError: false`), and uses `<manifest-path>.sig` when explicit `manifest`/`lock` paths are given. Without `require_signature`, both tools behave as before. Point your harness's MCP configuration at `python3 -m skillmoat mcp` (or an installed `skillmoat mcp`). The repo also ships an Agent Skill at `skills/skillmoat/SKILL.md`.

As with the CLI, a pinned `public_key` is the trust anchor; without it a signature proves consistency between manifest and signature file, not authorship. The pure-Python Ed25519 implementation is not constant-time.

## Limits

- SkillMoat is not a sandbox and does not intercept syscalls. It is a deterministic capability decision layer you can call from adapters and hooks.
- Capability extraction is deterministic regex/parser heuristics over `SKILL.md`, frontmatter `allowed-tools`, scripts, and text files; review the manifest before locking.
- `network` matching is exact host or `*.suffix` wildcard; a permitted domain can still carry exfiltration, and allowed-path checks are lexical (no symlink resolution).
- Harness-native adapters/proxy are roadmap items. The manifest is content-addressed and the lockfile pins its digest; detached Ed25519 signatures via `skillmoat sign` are optional, and without a pinned `--public-key` they prove consistency between manifest and signature artifact, not authorship.

## Development

```bash
python3 -m unittest discover -s tests -q
```

## License

MIT

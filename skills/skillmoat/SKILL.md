---
name: skillmoat
description: Portable capability firewall for AI agent skills. Generates deterministic capability manifests, pins them in lockfiles, verifies drift, and evaluates allow/deny capability requests.
---

# SkillMoat

Use SkillMoat before installing or running an untrusted agent skill. It turns a skill folder into a reviewable capability manifest and enforces declared capabilities deterministically.

## Commands

- `skillmoat lock <skill-dir>` — generate `skills.cap.json` and `skills.lock.json` in the skill directory.
- `skillmoat sign <skill-dir> --key private.key` — sign the existing manifest digest with Ed25519 and write `skills.cap.json.sig` without changing the manifest or lockfile. `--key` is a path to a 64-hex-character (32-byte) private seed (whitespace ignored); the seed is never printed. The sorted JSON artifact contains `schema_version`, `algorithm` (`ed25519`), `manifest_sha256`, `public_key`, and `signature`, and is excluded from `content_hash`.
- `skillmoat verify <skill-dir>` — confirm the skill files, manifest and lockfile still match.
- `skillmoat verify <skill-dir> --require-signature [--public-key public.key]` — also require a valid `skills.cap.json.sig`; missing, malformed, tampered, or mismatched signatures add `signature_missing`, `signature_invalid`, or `signature_mismatch` to `drift` and exit `1`. `--public-key` pins a 64-hex-character Ed25519 public key file.
- `skillmoat report <skill-dir>` — print a concise Markdown summary of `skills.cap.json` (manifest-only; lockfile and skill files are not verified).
- `skillmoat gate --skill-dir <skill-dir> --request '{"action":"network","host":"api.example.com"}'` — get a deterministic `allow`/`deny` decision.
- `skillmoat gate --skill-dir <skill-dir> --require-signature [--public-key public.key] --request '{"action":"tool","tool":"Read"}'` — deny (`2`, `allow: false`) with the signature reason code before capability evaluation when the required signature is missing or invalid. Explicit `--manifest`/`--lock` paths use `<manifest-path>.sig`. Without `--require-signature`, gate behavior is unchanged.
- `skillmoat gate --skill-dir <skill-dir> --request '{"action":"filesystem","path":"~/.ssh/id_rsa"}' --audit audit.jsonl` — log the decision in a hash-chained audit trail.
- `skillmoat audit-tail audit.jsonl --limit <N>` — print the last N audit decisions with per-entry verification status and whole-log verification result (positive integer limit required; exits `1` on tampering or invalid input).
- `skillmoat gate-hook --harness claude-code --skill-dir <skill-dir> [--require-signature [--public-key public.key]]` — read a Claude Code `PreToolUse` JSON payload from stdin and exit `0` allow, `2` deny (`skillmoat: <reason>` on stderr), or `1` for an unsupported harness or missing `--skill-dir`. Maps `WebFetch` URLs to network checks and file-tool paths (`Read`/`Write`/`Edit`/`MultiEdit` `file_path`, `NotebookEdit` `notebook_path`) to filesystem checks; other tools only check the allowed tool name. `--require-signature` checks `skills.cap.json.sig` in `--skill-dir` before capabilities and fails closed with exit `2` (`signature_missing`, `signature_invalid`, `signature_mismatch`); `--public-key` pins the Ed25519 public key file. Malformed input, missing/bad manifest or lockfile, drift, and signature failures fail closed with exit `2`. Unmapped arguments such as `Bash` commands are not inspected.
- `skillmoat hook-config --harness opencode|claude-code|codex` — print a JSON envelope with an example harness-native MCP or hook config snippet (JSON for `opencode`/`claude-code`, TOML for `codex`) and notes. Snippets are examples, not automatic adapters; replace `/path/to/skill` in the `claude-code` hook with the locked skill directory. Gate exit codes: `0` allow, `2` deny, `1` usage/error.
- `skillmoat mcp` — start the stdio MCP server exposing `skillmoat_manifest`, `skillmoat_verify`, and `skillmoat_gate`. Both `skillmoat_verify` and `skillmoat_gate` accept optional `require_signature` (boolean) and `public_key` (pinned Ed25519 key file path); gate signature denials are normal decision payloads (`allow: false`, `reason: signature_*`, `isError: false`), and explicit `manifest`/`lock` paths use `<manifest-path>.sig`.

## Rules

- Review the generated `skills.cap.json` with a human before accepting a new lockfile. If a capability is undeclared, ask before editing the manifest or lockfile.
- An `allow` decision means a capability was declared; it is not proof that the skill is safe.
- Never widen `skills.cap.json` or regenerate `skills.lock.json` silently to bypass a denied request.
- Without a pinned `--public-key` (or MCP `public_key`), `--require-signature`/`require_signature` accepts the key embedded in `skills.cap.json.sig`: a signature then proves consistency between the manifest and the signature file, not authorship. A pinned public key is required as the trust anchor; pin it out of band to authenticate the signer. Pure-Python Ed25519 is not constant-time.
- Supported request shapes: `{"action":"network","host":"..."}`, `{"action":"filesystem","path":"..."}`, `{"action":"tool","tool":"..."}`, `{"action":"script","path":"..."}`, `{"action":"env","name":"..."}`.

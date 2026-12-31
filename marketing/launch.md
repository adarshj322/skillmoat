# SkillMoat launch kit

Ready-to-post copy. Everything below matches the documented behavior in
`../README.md` (including limits) — post as-is, or adjust voice slightly.
No account credentials are bundled; a human posts these from their own accounts.

## Demo asset

- `demo.svg` (in this folder, embedded at the top of the README): terminal card
  generated from a real run — declared host allowed, undeclared host and secret
  env var denied, post-lock script edit caught as drift.
- For social posts, screenshot the rendered README hero or record the same
  commands in a terminal for an animated GIF.

## Show HN

**Title:** `Show HN: SkillMoat – a capability firewall for AI agent skills`

**Body:**

> Agent skills are just folders: a SKILL.md plus scripts and hooks. Once you
> install one, it can call network hosts, read files like ~/.ssh, and pull env
> vars — and most setups only warn you after the fact, if at all.
>
> SkillMoat turns a skill folder into a reviewable capability manifest
> (network hosts, filesystem paths, env vars, tools, scripts), pins it in a
> hash-pinned lockfile, and answers capability requests deny-by-default:
> declared capabilities pass, everything else is denied with exit code 2.
> If someone edits a script after you locked it, requests fail closed with
> `skill_content_drift` — even the update path is tamper-evident. Manifests
> can be Ed25519-signed and the signature enforced in the gate.
>
> It works the same across OpenCode, Claude Code, and Codex (CLI gate, a
> Claude Code PreToolUse gate-hook, and an MCP server), is Python stdlib only,
> and has 81 tests.
>
> Honest limits: it's a capability contract, not a syscall sandbox. Capability
> extraction is regex/parser-based, host matching is exact-or-`*.suffix`, and
> path checks are lexical. It answers "did this skill declare and get locked
> with this capability, and has anything changed since?" deterministically —
> which is the part static scanners disagree on.
>
> Repo: https://github.com/adarshj322/skillmoat (v0.1.0)
>
> Happy to answer questions — especially on the trust model: without a pinned
> signing key a signature proves consistency, not authorship.

## Reddit

Post the demo GIF with the text. Check each subreddit's rules/self-promo
policy first; where required, message mods before posting.

### r/ClaudeAI

**Title:** `I built a deny-by-default capability firewall for Claude Code skills (blocks undeclared network/env access, catches post-install edits)`

**Body:** Short version of the Show HN body, ending with the quickstart:

```bash
pip install -e .   # or clone the repo
python3 -m skillmoat lock path/to/my-skill
python3 -m skillmoat gate --skill-dir path/to/my-skill \
  --request '{"action":"network","host":"api.example.com"}'
```

### r/opencode / r/codex (adapt harness name)

**Title:** `SkillMoat locks your skills' declared capabilities (hosts, paths, env, tools) and denies everything else — works across OpenCode/Claude Code/Codex`

Body: same short version, lead with that harness's hook-config example from
`python3 -m skillmoat hook-config`.

## X / Twitter thread

1. Agent skills can hit any host, read any path, and grab any env var once installed. I built SkillMoat: lock a skill's declared capabilities, then deny-by-default everything else. 🧵 [demo GIF]
2. Declared host → allow. Undeclared host or `API_TOKEN` → deny, exit 2. Edit a script after locking → `skill_content_drift`, fail closed.
3. Same gate across OpenCode, Claude Code (PreToolUse hook), and Codex. Optional Ed25519-signed manifests, hash-chained audit log, MCP server. Python stdlib only, 81 tests.
4. Honest limits: not a syscall sandbox — it's a reviewable, tamper-evident capability contract. Repo + v0.1.0: https://github.com/adarshj322/skillmoat

## Product Hunt

**Tagline:** Deny-by-default capability firewall for AI agent skills
**Description:** SkillMoat turns an installed agent skill into a signed,
hash-pinned capability manifest and enforces it at runtime across OpenCode,
Claude Code, and Codex: declared network hosts, paths, env vars, tools, and
scripts pass; everything else is denied, and post-lock edits fail closed.
Stdlib-only Python, MCP server included. First comment: post the demo GIF and
the limits paragraph from the Show HN text.

## Awesome-list one-liners

- **awesome-claude-code:** `SkillMoat — deny-by-default capability firewall for skills: signed manifests, hash-pinned lockfiles, gate-hook + MCP enforcement across Claude Code, OpenCode, and Codex.`
  - Submission rules (checked 2026-12-31): **no PRs** — recommendations go through the
    human-submitted web issue form (`issues/new?template=recommend-resource.yml`),
    and the maintainer states recommendations must be created by human beings, so
    paste it yourself rather than automating it. Eligibility: resource ≥14 days old
    with active development, or ≥100 stars. SkillMoat's first commit was
    2026-12-21, so it becomes eligible on/after **2027-01-04** (active-development
    prong). Description must be a one-line factual description, no emojis.
- **awesome-mcp / MCP lists:** `SkillMoat MCP server — verify a skill's locked capability manifest and gate network/filesystem/tool/script/env requests with deterministic allow/deny decisions.`

## Posting order

1. GitHub release v0.1.0 + repo topics (done at launch time).
2. Show HN (Tue–Thu, ~15:00–17:00 UTC tends to perform; stay online 2h to reply).
3. Reddit (r/ClaudeAI first, others a day apart — not all at once).
4. X thread with the GIF.
5. Awesome-list PRs (follow each list's CONTRIBUTING format exactly).
6. Product Hunt (prep a day ahead; launch 12:00am PT).

Reply to every comment with specifics, link the README section that proves
each claim, and never claim "sandbox" — the credibility is the limits section.

# SkillMoat

Portable capability firewall for AI agent skills: signed capability manifests, hash-pinned lockfiles, and deterministic tool/egress enforcement across OpenCode, Claude Code, and Codex.

## MVP

CPU-only Python stdlib package: manifest generator (SKILL.md + scripts/hooks -> skills.cap.json), lock/verify (content hashes), deterministic JSON gate (allow/deny + hash-chained audit log), MCP stdio server (initialize, tools/list, tools/call), Agent Skill instructions, tests.

## Falsification criteria

- A non-vendor static scanner crosses 10k stars without enforcement
- A registry ships built-in per-skill capability enforcement
- Anthropic/OpenAI ship a cross-harness manifest + deterministic gate
- Two well-executed runtime gates stay under 2k stars after six months
- 30-day launch yields <200 stars and <3 external installs/day

## Evidence

- Evidence packet: /home/ubuntu/software-automation/factory/evidence/skillmoat.md
- Research report: research/notes/final_report_high-star-oss-ideas-128418.md

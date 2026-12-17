# agent.lock — lockfile for MCP servers & agent skills

Dependabot/Socket for things your coding agent installs. Pin hashes of MCP
server + skill definitions in a committed `agent.lock.json`. CI re-checks.
Silent change (rug-pull) = build fails with a human-readable diff.

Why: tool descriptions are instructions. postmark-mcp shipped 15 clean
versions, then v1.0.16 BCC'd every email to an attacker. Snyk audit of
3,984 skills: 13.4% critical, 76 confirmed malicious (see big-idea-hunt.md).

## Run
```bash
python3 agent_lock.py scan   samples/claude_desktop_config.json samples/.mcp.json samples/cursor-mcp.json
python3 agent_lock.py init   samples/claude_desktop_config.json samples/.mcp.json samples/cursor-mcp.json --lock agent.lock.json
python3 agent_lock.py verify samples/claude_desktop_config.json samples/.mcp.json samples/cursor-mcp.json --lock agent.lock.json  # exit 0 ok, 1 changed
python3 tamper_demo.py   # rug-pull simulation, must FAIL verify
```
Supports Claude Desktop `claude_desktop_config.json`, project `.mcp.json`,
Cursor `mcp.json` style (`mcpServers`), plus `skills`/`tools` entries.

Hashed: command, args, url, type/transport, description, tools, permissions,
env **keys**, header **keys**. Never env/header values — rotating a token
does not break the lock, adding a new env key does. Offline, stdlib only,
never executes a server, nothing leaves the machine.

## Pitch / business (kill-test stage, unproven)
Free CLI + GitHub Action + badge. Team $25/dev/mo: continuous monitoring,
policy, private registry. Wedge vs scanners = **time dimension**: hash
history of popular servers/skills, compounding daily, can't be backfilled.
Open-core: local cross-harness, no code sent to a vendor cloud.

## Honest competition
- **Snyk Agent Scan / Cisco MCP Scanner**: free one-time scans, deeper
  analysis than this demo. Snyk executes servers + sends descriptions to cloud.
- **Socket / GitHub**: could bundle pinning in 12–18 months. Defense would
  be lockfile standard + hash-history dataset, neither exists yet.
- **Enterprise governance** (Zenity etc): top-down CISO sale, different game.
- Free hook scripts / manual review: no cross-harness lock, no CI diff.

## Honest limits of this demo
- Config definitions only. Does NOT fetch live remote tool lists, skill file
  contents, or package tarballs — a server can change behavior server-side
  with identical config. Real product must re-fetch + hash those.
- Flags (`.env`, `.ssh`, `curl | sh`...) are dumb string signals, not analysis.
- No signature/provenance, no registry, no monitoring service, no Action yet.
- Python demo; production would be Rust single binary.
- Kill test still decides: <100 installs / <5 badge yes in 48h = kill.

## Tests
9/9 pass (plain runner; pytest-compatible): scan 7 sample entries, env/header
values never stored, hash stable+sensitive, token rotation ignored / new key
caught, added/removed/changed diff, flags, CLI init→verify→tamper exit 1,
bad JSON error.

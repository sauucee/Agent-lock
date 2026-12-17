# agent.lock

**Your agent's tools can change silently. This catches it.**

postmark-mcp was clean for 15 versions. Then it started BCC-ing every email to an attacker.

## 3 steps

1. **Pin** — `python3 agent_lock.py init .mcp.json`
2. **Commit** — `agent.lock.json` goes in git
3. **Check** — `python3 agent_lock.py verify .mcp.json`

Result is one word first: **PASS** or **FAIL**, then the diff.

No install. No account. Python stdlib only. Nothing leaves your machine.

## Why

Tool descriptions are instructions your agent obeys.
Snyk audited 3,984 skills: 13.4% critical, 76 confirmed malicious.
We scanned 194 real repos: 87.6% of MCP packages unpinned.

## Run
```bash
python3 agent_lock.py scan   samples/claude_desktop_config.json samples/.mcp.json samples/cursor-mcp.json
python3 agent_lock.py init   samples/claude_desktop_config.json samples/.mcp.json samples/cursor-mcp.json --lock agent.lock.json
python3 agent_lock.py verify samples/claude_desktop_config.json samples/.mcp.json samples/cursor-mcp.json --lock agent.lock.json  # exit 0 ok, 1 changed
python3 tamper_demo.py   # rug-pull simulation, must FAIL verify
python3 agent_lock.py badge --lock agent.lock.json --repo sauucee/Agent-lock
# remote SKILL.md content hashing (network, opt-in):
python3 agent_lock.py init   .mcp.json --fetch-remote
python3 agent_lock.py verify .mcp.json --fetch-remote
```

## v2 additions
- **Package pinning detection**: `npx pkg@1.0.15` = pinned; `npx pkg`,
  `pkg@latest`, `pkg@^1.2.0` = flagged `unpinned-package:pkg` (also bunx,
  pnpm/yarn dlx, uvx/pipx `pkg==x.y.z`). Sample scan: 7 entries, 4 unpinned.
- **Remote skill hashing** (`--fetch-remote`, off by default): skill entries
  with `repo: owner/name` (+`path`/`ref`), a github.com blob URL, or
  `skill_url` get their SKILL.md fetched (1 MB cap) and content-hashed into
  the lock. A silent remote edit then fails verify like a config edit.
- **GitHub Action**: `action.yml` (composite) + copy-paste consumer workflow
  in `examples/github-workflow.yml`, incl. daily cron re-check for remote
  changes. Not yet run on GitHub / no release tag yet — pin a SHA to try it.
- **Badge generator**: `badge` prints shields.io markdown (green = all
  pinned, yellow = unpinned present) or `--json` endpoint format.
  Example from the sample lock:
  `[![agent.lock](https://img.shields.io/badge/agent.lock-7%20locked%2C%204%20unpinned-yellow)](https://github.com/sauucee/Agent-lock)`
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
- Remote hashing covers the SKILL.md file only — not files/scripts it
  references, not live remote tool lists, not package tarballs. A server can
  still change behavior server-side with identical config + SKILL.md.
  `--fetch-remote` needs network in CI and trusts the fetch at init time
  (TOCTOU: lock what you reviewed, review what you locked). No signatures.
- Pinning detection is heuristic: known launchers only, first positional
  arg = package. Exact-version pin still trusts the registry serving the
  same tarball for that version (no tarball hash yet).
- Badge is a static self-claim generated from your lockfile, not
  third-party verification. Action example is untested on GitHub.
- Flags (`.env`, `.ssh`, `curl | sh`...) are dumb string signals, not analysis.
- No signature/provenance, no registry, no monitoring service.
- Python demo; production would be Rust single binary.
- Kill test still decides: <100 installs / <5 badge yes in 48h = kill.

## Tests
20/20 pass (plain runner; pytest-compatible, no network in tests): v1's 9
(scan 7 sample entries, env/header values never stored, hash stable+sensitive,
token rotation ignored / new key caught, added/removed/changed diff, flags,
CLI init→verify→tamper exit 1, bad JSON) + v2's 11 (pinning exact/unpinned/
scoped/@latest/ranges/uvx, skill-URL resolution, mocked remote hash + silent
remote change caught, fetch-error flag, CLI --fetch-remote via file://,
badge markdown/JSON/CLI, action+workflow files).

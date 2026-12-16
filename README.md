# MCPShield

**Your MCP config is code your AI agent trusts. MCPShield checks it before your agent does.**

Static, offline security scanner for Model Context Protocol (MCP) server
configuration files. It never executes a server and never prints secret
values — only key names and locations. Python standard library only.

## Features

- **Plaintext secrets** in `env` (reported by key name only) and credentials
  embedded in args/URLs/headers
- **Tool-poisoning / hidden instructions** in descriptions & args
  ("ignore previous", "do not tell the user", "read ~/.ssh", "bcc", …) and
  exfiltration-style endpoints (webhook.site, requestbin, ngrok, …)
- **Remote server checks**: plain-HTTP (non-TLS) remotes, missing auth headers
- **Over-broad filesystem paths** (`/`, `~`, home directory) in server args
- **`npx -y` auto-install + unpinned packages**, and **typosquat-ish package
  names** compared against a small known-good list
- **Rug-pull detection**: `snapshot` hashes every server definition into a
  lockfile; `scan --lockfile` alerts on added / changed / removed servers
- Risk score (0–100) with severity + fix per finding, `--json` output,
  CI-friendly exit codes, auto-discovery of common config locations

## Install

```bash
git clone https://github.com/CyberKuldeep/MCPShield.git
cd MCPShield && pip install .
# or, once published:
pipx install git+https://github.com/CyberKuldeep/MCPShield.git
```

Requires Python 3.11+. No third-party dependencies.

## Usage

```bash
mcpshield scan examples/vulnerable-mcp.json   # scan one config (scan is default)
mcpshield examples/safe-mcp.json              # same, default command
mcpshield scan                                # auto-discover common locations
mcpshield scan config.json --json             # machine-readable
mcpshield snapshot config.json -o mcpshield.lock.json   # rug-pull baseline
mcpshield scan config.json --lockfile mcpshield.lock.json
```

Exit codes: `0` clean · `1` findings · `2` usage/parse error.

## Example output (real run, trimmed)

```console
$ mcpshield scan examples/vulnerable-mcp.json

== examples/vulnerable-mcp.json  (servers: files, helper, remote-tools)
  [CRITICAL] suspicious-instruction (helper): Contains hidden-instruction phrase: 'do not tell the user'.
             fix: Review this server/tool description manually; remove poisoned instructions.
  [CRITICAL] suspicious-instruction (helper): Contains hidden-instruction phrase: 'read ~/.ssh'.
             fix: Review this server/tool description manually; remove poisoned instructions.
  [HIGH    ] plaintext-secret (files): Environment variable 'GITHUB_TOKEN' looks like a secret stored in plaintext.
             fix: Move it to a secret manager / OS keychain and reference it at launch.
  [HIGH    ] over-broad-path (files): Argument grants access to a very broad path: '/'
             fix: Scope filesystem access to the smallest project directory needed.
  [HIGH    ] possible-typosquat (helper): Package '@modelcontextprotocol/server-filesytem' closely resembles known package '@modelcontextprotocol/server-filesystem' (similarity 0.99).
             fix: Verify the exact publisher/name on the registry before trusting it.
  [HIGH    ] non-tls-remote (remote-tools): Remote MCP server over plain HTTP: http://tools.example.com/mcp
             fix: Use HTTPS so tool calls and credentials are encrypted in transit.
  ...

Risk score: 100/100 (CRITICAL)  critical=2  high=6  medium=5

$ mcpshield scan examples/safe-mcp.json
== examples/safe-mcp.json  (servers: files, remote-tools)
  OK — no findings.
Risk score: 0/100 (CLEAN)
```

The example secret is an obviously fake placeholder
(`EXAMPLE-FAKE-TOKEN-not-a-real-secret`); detection is by key-name pattern
and the value is never printed.

## How it works

Parses `mcpServers`/`servers` JSON, then runs deterministic checks per
server definition: secret-shaped env keys (placeholders like `REPLACE_ME`
and `${VAR}` references are ignored), a hidden-instruction phrase list,
URL/transport rules, path-scope rules, launcher analysis (`npx`/`uvx`/`pnpm`/
`bunx`: `-y`, version pinning, name similarity via `difflib`), and SHA-256
hashing of canonical server JSON for the lockfile diff. Heuristics can
false-positive — treat findings as "review this", not proof of malice.

## Roadmap

- Larger known-package registry + publisher verification hints
- SARIF output for code-scanning dashboards
- Checks for tool-description changes between snapshots (per-tool diff)

## Authorized use

Defensive tool for configs you own or are authorized to review. It performs
no network access and executes nothing from the config.

---

Built by Veylance Security — Want a complete VAPT? Book a free 30-minute
scoping call: contact@veylancesecurity.com

MIT License — see [LICENSE](LICENSE).

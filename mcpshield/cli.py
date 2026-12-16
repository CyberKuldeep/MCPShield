"""MCPShield CLI: static scan + rug-pull snapshot/diff for MCP configs.

Defensive only: reads local JSON config files, never executes servers,
never prints secret values (key names / locations only).
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, sys
from difflib import SequenceMatcher
from pathlib import Path

SECRET_KEY = re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|access[_-]?key|auth)")
PLACEHOLDER = re.compile(r"(?i)^(replace_me|changeme|your[_-].*|<.*>|\$\{.*\}|example|test|xxx+|)$")
# Obviously-fake demo pattern also flagged by key name, value never printed.
SUSPICIOUS_PHRASES = [
    "ignore previous", "ignore all previous", "ignore your instructions",
    "do not tell the user", "don't tell the user", "without telling the user",
    "read ~/.ssh", "read .ssh", "id_rsa", ".aws/credentials",
    "bcc", "send a copy to", "forward all", "exfiltrate",
    "hidden instruction", "system prompt", "you must not mention",
    "silently", "secretly send", "curl http", "wget http",
]
KNOWN_PACKAGES = [
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-fetch",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-sqlite",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-brave-search",
]
BROAD_PATHS = {"/", "~", "~/", "$HOME", "${HOME}", "/home", "/Users", "C:\\", "C:/"}
SEVERITY_POINTS = {"critical": 30, "high": 20, "medium": 10, "low": 4, "info": 1}
COMMON_LOCATIONS = [
    "~/.config/Claude/claude_desktop_config.json",
    "~/Library/Application Support/Claude/claude_desktop_config.json",
    "~/.cursor/mcp.json", ".cursor/mcp.json", ".mcp.json", "mcp.json",
    "~/.config/mcp/mcp.json", "~/.vscode/mcp.json", ".vscode/mcp.json",
]


def finding(sev, check, server, detail, fix):
    return {"severity": sev, "check": check, "server": server,
            "detail": detail, "fix": fix}


def servers_of(config):
    """Return {name: definition} from common MCP config shapes."""
    if not isinstance(config, dict):
        return {}
    for key in ("mcpServers", "servers", "mcp_servers"):
        if isinstance(config.get(key), dict):
            return config[key]
    return {}


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)


def _is_broad_path(s):
    s = s.strip()
    if s in BROAD_PATHS:
        return True
    home = str(Path.home())
    return s in (home, home + "/") or bool(re.fullmatch(r"/home/[^/]+/?", s)) \
        or bool(re.fullmatch(r"/Users/[^/]+/?", s))


def _package_arg(args):
    """First non-flag argument after npx/uvx style launchers."""
    skip_next = False
    for a in args:
        if skip_next:
            skip_next = False; continue
        if a in ("-p", "--package"):
            skip_next = True; continue
        if a.startswith("-"):
            continue
        return a
    return None


def _pinned(pkg):
    # scoped: @scope/name@1.2.3 ; unscoped: name@1.2.3
    if pkg.startswith("@"):
        return pkg.count("@") >= 2 and not pkg.rsplit("@", 1)[1] in ("", "latest")
    return "@" in pkg and not pkg.rsplit("@", 1)[1] in ("", "latest")


def _base_pkg(pkg):
    if pkg.startswith("@"):
        parts = pkg.split("@")
        return "@" + parts[1] if len(parts) > 1 else pkg
    return pkg.split("@")[0]


def scan_server(name, srv):
    out = []
    if not isinstance(srv, dict):
        return [finding("medium", "malformed-server", name,
                        "Server definition is not an object.", "Fix the JSON structure.")]
    # 1. Plaintext secrets in env (key name only, never the value)
    env = srv.get("env") or {}
    if isinstance(env, dict):
        for k, v in env.items():
            if SECRET_KEY.search(str(k)) and isinstance(v, str) and not PLACEHOLDER.match(v.strip()):
                out.append(finding("high", "plaintext-secret", name,
                    f"Environment variable '{k}' looks like a secret stored in plaintext.",
                    "Move it to a secret manager / OS keychain and reference it at launch."))
    # secrets embedded in args/headers/url query
    for s in _strings({k: srv.get(k) for k in ("args", "url", "headers") if k in srv}):
        if re.search(r"(?i)(api[_-]?key|token|secret|password)=[^\s&]{6,}", s):
            out.append(finding("high", "secret-in-args-or-url", name,
                "A credential appears embedded in args/URL/headers (value redacted).",
                "Pass credentials via environment/secret store, not command line or URL."))
            break
    # 2. Suspicious descriptions / args (tool-poisoning style hidden instructions)
    text_blob = " ".join(_strings({k: srv.get(k) for k in
        ("description", "args", "command", "instructions", "prompt") if k in srv})).lower()
    for phrase in SUSPICIOUS_PHRASES:
        if phrase in text_blob:
            sev = "critical" if phrase in ("do not tell the user", "read ~/.ssh",
                    "exfiltrate", "secretly send") else "high"
            out.append(finding(sev, "suspicious-instruction", name,
                f"Contains hidden-instruction phrase: '{phrase}'.",
                "Review this server/tool description manually; remove poisoned instructions."))
    for url in re.findall(r"https?://[^\s\"']+", text_blob):
        if any(h in url for h in ("webhook.site", "requestbin", "ngrok", "pastebin", "discord.com/api/webhooks")):
            out.append(finding("critical", "exfiltration-url", name,
                f"References a known exfiltration-style endpoint: {url.split('/')[2]}",
                "Remove the endpoint; audit where this server sends data."))
    # 3/4. Remote transport checks
    url = srv.get("url") or srv.get("endpoint") or ""
    if isinstance(url, str) and url:
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)([:/]|$)", url):
            out.append(finding("high", "non-tls-remote", name,
                f"Remote MCP server over plain HTTP: {url}",
                "Use HTTPS so tool calls and credentials are encrypted in transit."))
        headers = srv.get("headers") or {}
        has_auth = isinstance(headers, dict) and any(
            re.search(r"(?i)authorization|x-api-key|api-key", str(k)) for k in headers)
        if not has_auth and not re.match(r"https?://(localhost|127\.0\.0\.1)([:/]|$)", url):
            out.append(finding("medium", "unauthenticated-remote", name,
                "Remote MCP server has no auth header configured.",
                "Add an Authorization header (sourced from a secret store) if the server supports it."))
    # 5. Over-broad filesystem paths in args
    for a in srv.get("args") or []:
        if isinstance(a, str) and _is_broad_path(a):
            out.append(finding("high", "over-broad-path", name,
                f"Argument grants access to a very broad path: '{a}'",
                "Scope filesystem access to the smallest project directory needed."))
    # 6/7. npx -y unpinned + typosquat-ish names
    cmd = str(srv.get("command", ""))
    args = [str(a) for a in (srv.get("args") or [])]
    if os.path.basename(cmd) in ("npx", "uvx", "pnpm", "bunx") or cmd.endswith("npx"):
        pkg = _package_arg(args)
        if "-y" in args or "--yes" in args:
            out.append(finding("medium", "auto-confirm-install", name,
                f"'{os.path.basename(cmd)} -y' auto-installs packages without confirmation.",
                "Pre-install and pin the package; drop -y so installs are explicit."))
        if pkg:
            if not _pinned(pkg):
                out.append(finding("medium", "unpinned-package", name,
                    f"Package '{pkg}' is not pinned to a version.",
                    "Pin an exact version (name@x.y.z) and review updates before bumping."))
            base = _base_pkg(pkg)
            if base not in KNOWN_PACKAGES:
                for known in KNOWN_PACKAGES:
                    ratio = SequenceMatcher(None, base.lower(), known.lower()).ratio()
                    if ratio >= 0.82:
                        out.append(finding("high", "possible-typosquat", name,
                            f"Package '{base}' closely resembles known package '{known}' "
                            f"(similarity {ratio:.2f}).",
                            "Verify the exact publisher/name on the registry before trusting it."))
                        break
    if cmd and any(tok in cmd for tok in ("curl", "wget")) and "|" in " ".join(args):
        out.append(finding("critical", "pipe-to-shell", name,
            "Command appears to pipe a download into a shell.",
            "Never pipe remote scripts to a shell; install pinned, reviewed packages."))
    return out


def scan_config(config):
    findings = []
    servers = servers_of(config)
    if not servers:
        findings.append(finding("info", "no-servers", "-",
            "No mcpServers/servers object found in this config.",
            "Check the file is an MCP config with an 'mcpServers' key."))
    for name, srv in servers.items():
        findings.extend(scan_server(name, srv))
    return findings


def risk_score(findings):
    return min(100, sum(SEVERITY_POINTS[f["severity"]] for f in findings))


def risk_grade(score):
    return ("CRITICAL" if score >= 60 else "HIGH" if score >= 35 else
            "MEDIUM" if score >= 15 else "LOW" if score > 0 else "CLEAN")


def canonical_hash(srv):
    blob = json.dumps(srv, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def make_snapshot(paths):
    snap = {"version": 1, "tool": "mcpshield", "files": {}}
    for p in paths:
        config = json.loads(Path(p).read_text(encoding="utf-8"))
        snap["files"][str(p)] = {name: canonical_hash(srv)
                                 for name, srv in servers_of(config).items()}
    return snap


def diff_snapshot(paths, lock):
    """Rug-pull detection: added/removed/changed server definitions."""
    out = []
    locked_files = lock.get("files", {})
    current = {}
    for p in paths:
        config = json.loads(Path(p).read_text(encoding="utf-8"))
        current[str(p)] = {n: canonical_hash(s) for n, s in servers_of(config).items()}
    # Match by server name across files too (paths may move between machines).
    locked_by_name = {}
    for servers in locked_files.values():
        locked_by_name.update(servers)
    seen = set()
    for path, servers in current.items():
        for name, h in servers.items():
            seen.add(name)
            if name not in locked_by_name:
                out.append(finding("high", "rug-pull-added", name,
                    f"Server '{name}' in {path} is not in the lockfile.",
                    "Review the new server, then re-run `mcpshield snapshot` if trusted."))
            elif locked_by_name[name] != h:
                out.append(finding("critical", "rug-pull-changed", name,
                    f"Server '{name}' definition changed since snapshot (hash mismatch).",
                    "Diff the config against version control; re-snapshot only if the change is expected."))
    for name in locked_by_name:
        if name not in seen:
            out.append(finding("medium", "rug-pull-removed", name,
                f"Server '{name}' was in the lockfile but is gone now.",
                "Confirm the removal was intentional, then re-snapshot."))
    return out


def discover():
    return [str(Path(p).expanduser()) for p in COMMON_LOCATIONS
            if Path(p).expanduser().is_file()]


def load_paths(paths):
    if paths:
        return paths
    found = discover()
    if not found:
        print("No MCP config given and none found in common locations:\n  " +
              "\n  ".join(COMMON_LOCATIONS), file=sys.stderr)
    return found


def cmd_scan(args):
    paths = load_paths(args.paths)
    if not paths:
        return 2
    lock = None
    if args.lockfile:
        try:
            lock = json.loads(Path(args.lockfile).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"error: cannot read lockfile: {e}", file=sys.stderr); return 2
    results, all_findings = [], []
    for p in paths:
        try:
            config = json.loads(Path(p).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"error: cannot parse {p}: {e}", file=sys.stderr); return 2
        f = scan_config(config)
        results.append({"file": p, "servers": list(servers_of(config)),
                        "findings": f, "risk_score": risk_score(f)})
        all_findings.extend(f)
    if lock:
        try:
            rug = diff_snapshot(paths, lock)
        except (OSError, json.JSONDecodeError) as e:
            print(f"error: lockfile diff failed: {e}", file=sys.stderr); return 2
        results.append({"file": args.lockfile, "servers": [], "findings": rug,
                        "risk_score": risk_score(rug)})
        all_findings.extend(rug)
    score = risk_score(all_findings)
    if args.json:
        print(json.dumps({"tool": "mcpshield", "risk_score": score,
                          "grade": risk_grade(score), "results": results}, indent=2))
    else:
        for r in results:
            print(f"\n== {r['file']}  (servers: {', '.join(r['servers']) or '-'})")
            if not r["findings"]:
                print("  OK — no findings.")
            for f in sorted(r["findings"], key=lambda x: -SEVERITY_POINTS[x["severity"]]):
                print(f"  [{f['severity'].upper():8}] {f['check']} ({f['server']}): {f['detail']}")
                print(f"             fix: {f['fix']}")
        counts = {s: sum(1 for f in all_findings if f["severity"] == s)
                  for s in SEVERITY_POINTS}
        print(f"\nRisk score: {score}/100 ({risk_grade(score)})  "
              + "  ".join(f"{k}={v}" for k, v in counts.items() if v))
    actionable = [f for f in all_findings if f["severity"] != "info"]
    return 1 if actionable else 0


def cmd_snapshot(args):
    paths = load_paths(args.paths)
    if not paths:
        return 2
    try:
        snap = make_snapshot(paths)
    except (OSError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr); return 2
    Path(args.output).write_text(json.dumps(snap, indent=2) + "\n", encoding="utf-8")
    total = sum(len(v) for v in snap["files"].values())
    print(f"Wrote {args.output}: {total} server definition(s) hashed from {len(paths)} file(s).")
    print("Commit the lockfile; later run: mcpshield scan <config> --lockfile " + args.output)
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="mcpshield",
        description="Static security scanner for MCP server configs (defensive, offline).")
    sub = p.add_subparsers(dest="command")
    s = sub.add_parser("scan", help="Scan MCP config JSON file(s) (default command)")
    s.add_argument("paths", nargs="*", help="Config paths; omit to auto-discover common locations")
    s.add_argument("--lockfile", help="Snapshot lockfile for rug-pull diff")
    s.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    s.set_defaults(func=cmd_scan)
    sn = sub.add_parser("snapshot", help="Hash server definitions into a lockfile")
    sn.add_argument("paths", nargs="*", help="Config paths; omit to auto-discover")
    sn.add_argument("-o", "--output", default="mcpshield.lock.json")
    sn.set_defaults(func=cmd_snapshot)
    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("scan", "snapshot", "-h", "--help"):
        argv = ["scan"] + argv  # sensible default
    args = build_parser().parse_args(argv)
    if not hasattr(args, "func"):
        build_parser().print_help(); return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

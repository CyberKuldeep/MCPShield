import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mcpshield.cli import (scan_config, scan_server, risk_score, make_snapshot,
                           diff_snapshot, main, servers_of)

VULN = json.loads((Path(__file__).parents[1] / "examples/vulnerable-mcp.json").read_text())
SAFE = json.loads((Path(__file__).parents[1] / "examples/safe-mcp.json").read_text())

def checks(findings): return {f["check"] for f in findings}

class TestScan(unittest.TestCase):
    def test_vulnerable_example_flags_core_issues(self):
        c = checks(scan_config(VULN))
        for expected in ("plaintext-secret", "suspicious-instruction", "non-tls-remote",
                         "unauthenticated-remote", "over-broad-path", "unpinned-package",
                         "auto-confirm-install", "possible-typosquat"):
            self.assertIn(expected, c)

    def test_safe_example_is_clean(self):
        self.assertEqual(scan_config(SAFE), [])

    def test_secret_value_never_reported(self):
        blob = json.dumps(scan_config(VULN))
        self.assertNotIn("EXAMPLE-FAKE-TOKEN", blob)
        self.assertIn("GITHUB_TOKEN", blob)  # key name only

    def test_placeholder_env_not_flagged(self):
        f = scan_server("x", {"command": "node", "args": ["s.js"],
                              "env": {"API_KEY": "REPLACE_ME"}})
        self.assertNotIn("plaintext-secret", checks(f))

    def test_home_path_flagged_but_project_path_ok(self):
        broad = scan_server("x", {"command": "npx", "args": ["pkg@1.0.0", "~"]})
        ok = scan_server("x", {"command": "npx", "args": ["pkg@1.0.0", "/home/u/proj"]})
        self.assertIn("over-broad-path", checks(broad))
        self.assertNotIn("over-broad-path", checks(ok))

    def test_localhost_http_not_flagged(self):
        f = scan_server("x", {"url": "http://localhost:8080/mcp"})
        self.assertEqual(f, [])

    def test_risk_score_capped_and_ordered(self):
        self.assertEqual(risk_score([]), 0)
        self.assertGreater(risk_score(scan_config(VULN)), 50)
        self.assertLessEqual(risk_score(scan_config(VULN)), 100)

    def test_servers_of_shapes(self):
        self.assertEqual(list(servers_of({"servers": {"a": {}}})), ["a"])
        self.assertEqual(servers_of({"nope": 1}), {})

class TestSnapshot(unittest.TestCase):
    def _write(self, cfg):
        d = tempfile.mkdtemp(); p = Path(d) / "mcp.json"
        p.write_text(json.dumps(cfg)); return str(p)

    def test_no_change_no_rugpull(self):
        p = self._write(SAFE)
        self.assertEqual(diff_snapshot([p], make_snapshot([p])), [])

    def test_changed_definition_detected(self):
        p = self._write(SAFE); lock = make_snapshot([p])
        changed = json.loads(json.dumps(SAFE))
        changed["mcpServers"]["files"]["args"].append("/etc")
        Path(p).write_text(json.dumps(changed))
        self.assertIn("rug-pull-changed", checks(diff_snapshot([p], lock)))

    def test_added_and_removed_detected(self):
        p = self._write(SAFE); lock = make_snapshot([p])
        other = {"mcpServers": {"brand-new": {"command": "node", "args": ["x.js"]}}}
        Path(p).write_text(json.dumps(other))
        c = checks(diff_snapshot([p], lock))
        self.assertIn("rug-pull-added", c); self.assertIn("rug-pull-removed", c)

class TestCLI(unittest.TestCase):
    def test_exit_codes(self):
        base = Path(__file__).parents[1] / "examples"
        self.assertEqual(main(["scan", str(base / "safe-mcp.json")]), 0)
        self.assertEqual(main(["scan", str(base / "vulnerable-mcp.json")]), 1)
        self.assertEqual(main(["scan", "/nonexistent/mcp.json"]), 2)

    def test_default_command_is_scan(self):
        base = Path(__file__).parents[1] / "examples"
        self.assertEqual(main([str(base / "safe-mcp.json")]), 0)

if __name__ == "__main__":
    unittest.main()

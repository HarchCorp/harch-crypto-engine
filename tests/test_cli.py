#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the harch-crypto CLI (harch_crypto/cli.py).

User-input failure modes must exit 2 with a clear one-line message on
stderr — never a traceback (malformed register/inventory JSON, missing
files, a --scope path that does not exist...). Success paths stay
byte-compatible: same files written, same exit 0.

Run from the repository root:
    python3 -m unittest discover -s tests -v
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harch_crypto import cli  # noqa: E402


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="harch-cli-test-")
        self.scope = os.path.join(self.tmp, "scope")
        os.makedirs(self.scope)
        # one source-reference asset (RSA) the register below maps to a system
        with open(os.path.join(self.scope, "svc.py"), "w", encoding="utf-8") as f:
            f.write("key = rsa.generate_private_key(public_exponent=65537)\n")
        self.inv_path = os.path.join(self.tmp, "inv.json")
        self.graph_path = os.path.join(self.tmp, "graph.json")
        self.register_path = os.path.join(self.tmp, "register.json")
        with open(self.register_path, "w", encoding="utf-8") as f:
            json.dump({os.path.join(self.scope, "svc.py"): dict(
                protects="svc system", sensitivity=3, horizon=2032, complexity=2)}, f)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        """Run cli.main(argv) with stdout/stderr captured; returns (code, out, err)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def scan(self):
        code, out, _err = self.run_cli(["scan", "--scope", self.scope,
                                        "--out", self.inv_path])
        self.assertEqual(code, 0, out)
        return json.load(open(self.inv_path))

    # -- success paths -----------------------------------------------------

    def test_scan_then_graph_builds_chain(self):
        inv = self.scan()
        self.assertTrue(any(a["algorithm"] == "rsa"
                            for a in inv["assets"]))
        code, out, err = self.run_cli(["graph", "--inventory", self.inv_path,
                                        "--register", self.register_path,
                                        "--out", self.graph_path])
        self.assertEqual(code, 0, out + err)
        self.assertEqual(err, "")  # every register key matched an asset
        graph = json.load(open(self.graph_path))
        self.assertEqual(graph["schema"], "harch-crypto-dependency-graph/1.0")
        self.assertEqual(len(graph["chains"]), 1)

    def test_graph_accepts_bare_asset_list_inventory(self):
        """A bare list of assets is a documented build_graph input — the CLI
        used to crash with AttributeError ('list' object has no 'get')."""
        with open(self.inv_path, "w", encoding="utf-8") as f:
            json.dump([dict(kind="source-reference", location=os.path.join(self.scope, "svc.py"),
                            algorithm="rsa", language="python", occurrences=1)], f)
        code, out, err = self.run_cli(["graph", "--inventory", self.inv_path,
                                       "--register", self.register_path,
                                       "--out", self.graph_path])
        self.assertEqual(code, 0, out + err)
        graph = json.load(open(self.graph_path))
        self.assertEqual(len(graph["chains"]), 1)

    # -- user-input failure modes: exit 2, message, no traceback ------------

    def test_scan_nonexistent_scope_exits_2(self):
        code, _out, err = self.run_cli(["scan", "--scope",
                                        os.path.join(self.tmp, "nope"),
                                        "--out", self.inv_path])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)
        self.assertNotIn("Traceback", err)
        self.assertFalse(os.path.exists(self.inv_path))  # nothing was written

    def test_report_nonexistent_scope_exits_2(self):
        code, _out, err = self.run_cli(["report", "--scope",
                                        os.path.join(self.tmp, "nope"),
                                        "--json", os.path.join(self.tmp, "r.json")])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_graph_without_inventory_or_scope_exits_2(self):
        code, _out, err = self.run_cli(["graph", "--out", self.graph_path])
        self.assertEqual(code, 2)
        self.assertIn("--inventory", err)

    def test_graph_missing_inventory_file_exits_2(self):
        code, _out, err = self.run_cli(["graph", "--inventory",
                                        os.path.join(self.tmp, "missing.json"),
                                        "--out", self.graph_path])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_graph_malformed_inventory_json_exits_2(self):
        bad = os.path.join(self.tmp, "bad.json")
        with open(bad, "w", encoding="utf-8") as f:
            f.write("{not json")
        code, _out, err = self.run_cli(["graph", "--inventory", bad,
                                        "--out", self.graph_path])
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err)

    def test_graph_inventory_without_assets_key_exits_2(self):
        bad = os.path.join(self.tmp, "noassets.json")
        with open(bad, "w", encoding="utf-8") as f:
            json.dump({"engine": "x"}, f)
        code, _out, err = self.run_cli(["graph", "--inventory", bad,
                                        "--out", self.graph_path])
        self.assertEqual(code, 2)
        self.assertIn("'assets'", err)

    def test_graph_missing_register_exits_2(self):
        self.scan()
        code, _out, err = self.run_cli(["graph", "--inventory", self.inv_path,
                                        "--register", os.path.join(self.tmp, "nope.json"),
                                        "--out", self.graph_path])
        self.assertEqual(code, 2)
        self.assertIn("register file not found", err)

    def test_graph_malformed_register_exits_2(self):
        self.scan()
        bad = os.path.join(self.tmp, "badreg.json")
        with open(bad, "w", encoding="utf-8") as f:
            f.write("[1, 2]")
        code, _out, err = self.run_cli(["graph", "--inventory", self.inv_path,
                                        "--register", bad, "--out", self.graph_path])
        self.assertEqual(code, 2)
        self.assertIn("must be a JSON object", err)

    def test_graph_bad_register_value_types_exit_2(self):
        """A non-integer sensitivity used to crash with a ValueError
        traceback deep inside risk.score(); now a clear message, exit 2."""
        self.scan()
        bad = os.path.join(self.tmp, "badtypes.json")
        with open(bad, "w", encoding="utf-8") as f:
            json.dump({os.path.join(self.scope, "svc.py"): dict(
                protects="svc system", sensitivity="high",
                horizon="soon", complexity=2)}, f)
        code, _out, err = self.run_cli(["graph", "--inventory", self.inv_path,
                                        "--register", bad, "--out", self.graph_path])
        self.assertEqual(code, 2)
        self.assertIn("sensitivity", err)
        self.assertIn("must be an integer", err)

    def test_graph_register_entry_not_object_exits_2(self):
        self.scan()
        bad = os.path.join(self.tmp, "badentry.json")
        with open(bad, "w", encoding="utf-8") as f:
            json.dump({os.path.join(self.scope, "svc.py"): 3}, f)
        code, _out, err = self.run_cli(["graph", "--inventory", self.inv_path,
                                        "--register", bad, "--out", self.graph_path])
        self.assertEqual(code, 2)
        self.assertIn("must be an object", err)

    # -- the silent-empty-graph trap ----------------------------------------

    def test_graph_warns_when_register_matches_no_asset(self):
        """Register keys that match no asset (e.g. absolute register paths vs
        a relative scan) silently produced a graph with zero protects edges
        and zero chains. The CLI now warns on stderr (still exit 0 — a
        register may legitimately cover several scan passes)."""
        self.scan()
        ghost = os.path.join(self.tmp, "ghostreg.json")
        with open(ghost, "w", encoding="utf-8") as f:
            json.dump({os.path.join(self.tmp, "elsewhere.pem"): dict(
                protects="ghost system", sensitivity=2, horizon=2030, complexity=1)}, f)
        code, _out, err = self.run_cli(["graph", "--inventory", self.inv_path,
                                        "--register", ghost, "--out", self.graph_path])
        self.assertEqual(code, 0)
        self.assertIn("warning: 1 register entry matches no inventoried asset", err)
        graph = json.load(open(self.graph_path))
        self.assertEqual(graph["chains"], [])


if __name__ == "__main__":
    unittest.main()

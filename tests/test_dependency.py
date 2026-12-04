#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the dependency graph (harch_crypto/dependency.py).

Self-contained fixtures are generated with openssl in a temp directory (the
accepted dependency of the engine): a lab root CA (RSA-3072), a CA-signed
RSA-2048 leaf, an unrelated rogue key and a self-signed EC P-256 certificate.

Run from the repository root:
    python3 -m unittest discover -s tests -v
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harch_crypto import discovery, risk, dependency  # noqa: E402


def _sh(args):
    p = subprocess.run(args, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError("%s failed: %s" % (" ".join(args),
                                              p.stderr.decode()[:200]))


class DependencyGraphTestCase(unittest.TestCase):
    """One openssl-generated fixture set shared by all graph tests."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="harch-graph-test-")
        d = cls.tmp
        # lab root CA (RSA-3072)
        _sh(["openssl", "req", "-x509", "-newkey", "rsa:3072",
             "-keyout", d + "/ca.key", "-out", d + "/ca.pem",
             "-days", "30", "-nodes", "-subj", "/CN=test-root-ca.harch"])
        # CA-signed RSA-2048 leaf
        _sh(["openssl", "req", "-new", "-newkey", "rsa:2048",
             "-keyout", d + "/leaf.key", "-out", d + "/leaf.csr",
             "-nodes", "-subj", "/CN=test-leaf.harch"])
        _sh(["openssl", "x509", "-req", "-in", d + "/leaf.csr",
             "-CA", d + "/ca.pem", "-CAkey", d + "/ca.key",
             "-CAcreateserial", "-days", "30", "-out", d + "/leaf.pem"])
        # unrelated private key (must NOT key_match anything)
        _sh(["openssl", "genrsa", "-out", d + "/rogue.key", "2048"])
        # self-signed EC P-256 certificate (issuer == own subject)
        _sh(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
             "-out", d + "/orphan.key"])
        _sh(["openssl", "req", "-x509", "-key", d + "/orphan.key",
             "-out", d + "/orphan.pem", "-days", "30", "-nodes",
             "-subj", "/CN=test-orphan.harch"])

        cls.assets = discovery.collect_certfiles([d])
        by_loc = {str(a["location"]): a for a in cls.assets}
        cls.ca = by_loc[d + "/ca.pem"]
        cls.ca_key = by_loc[d + "/ca.key"]
        cls.leaf = by_loc[d + "/leaf.pem"]
        cls.leaf_key = by_loc[d + "/leaf.key"]
        cls.rogue_key = by_loc[d + "/rogue.key"]
        cls.orphan = by_loc[d + "/orphan.pem"]
        cls.orphan_key = by_loc[d + "/orphan.key"]

        cls.register = {
            d + "/leaf.pem": dict(protects="test leaf system",
                                  sensitivity=3, horizon=2032, complexity=2),
            d + "/ca.pem": dict(protects="test root of trust",
                                sensitivity=4, horizon=2034, complexity=2),
        }
        cls.inventory = dict(assets=list(cls.assets))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # -- helpers ----------------------------------------------------------

    def build(self, assets=None, register=None):
        assets = self.assets if assets is None else assets
        register = self.register if register is None else register
        graph = dependency.build_graph(dict(assets=list(assets)), register)
        queue = risk.prioritize(list(assets), register or {})
        graph["chains"] = dependency.analyze_chains(graph, queue)
        return graph

    def edges(self, graph, kind):
        return [e for e in graph["edges"] if e["type"] == kind]

    # -- system nodes + protects edges ------------------------------------

    def test_system_nodes_distinct_protects_values(self):
        reg = {
            self.leaf["location"]: dict(protects="Payments / Card Data (EU)",
                                        sensitivity=3, horizon=2032, complexity=2),
            self.rogue_key["location"]: dict(protects="payments card data eu",
                                             sensitivity=1, horizon=2028, complexity=1),
            self.ca["location"]: dict(protects="root of trust",
                                      sensitivity=4, horizon=2034, complexity=2),
        }
        graph = self.build(register=reg)
        systems = {n["id"]: n for n in graph["nodes"] if n["type"] == "system"}
        # "Payments / Card Data (EU)" and "payments card data eu" slug to the
        # same id -> ONE node, labelled with the first register entry in the
        # deterministic (sorted-location) order; "root of trust" is distinct
        self.assertEqual(set(systems), {"sys:payments-card-data-eu",
                                        "sys:root-of-trust"})
        self.assertEqual(systems["sys:payments-card-data-eu"]["label"],
                         "Payments / Card Data (EU)")
        self.assertEqual(systems["sys:root-of-trust"]["label"], "root of trust")
        self.assertEqual([n["id"] for n in graph["nodes"]],
                         sorted(n["id"] for n in graph["nodes"]))

    def test_protects_edges_and_unknown_register_locations(self):
        ghost = os.path.join(self.tmp, "never-scanned.pem")
        reg = dict(self.register)
        reg[ghost] = dict(protects="ghost system", sensitivity=2,
                          horizon=2030, complexity=1)
        graph = self.build(register=reg)
        protects = self.edges(graph, "protects")
        by_from = {}
        for e in protects:
            by_from.setdefault(e["from"], []).append(e["to"])
        self.assertIn("asset:" + self.leaf["location"],
                      by_from.get("sys:test-leaf-system", []))
        self.assertIn("asset:" + self.ca["location"],
                      by_from.get("sys:test-root-of-trust", []))
        # unknown location: no protects edge invented, no dangling reference
        self.assertNotIn("sys:ghost-system", by_from)
        ids = {n["id"] for n in graph["nodes"]}
        for e in graph["edges"]:
            self.assertIn(e["from"], ids)
            self.assertIn(e["to"], ids)
        self.assertEqual(dependency.validate_graph(graph), [])

    def test_empty_register(self):
        graph = self.build(register={})
        self.assertEqual([n for n in graph["nodes"] if n["type"] == "system"], [])
        self.assertEqual(self.edges(graph, "protects"), [])
        self.assertEqual(graph["chains"], [])
        self.assertEqual(dependency.validate_graph(graph), [])

    # -- algorithm nodes ---------------------------------------------------

    def test_algorithm_nodes_deduped_and_consistent_with_risk_kb(self):
        graph = self.build()
        algos = {n["id"]: n for n in graph["nodes"] if n["type"] == "algorithm"}
        # leaf cert (rsaEncryption/2048), leaf key (rsa/2048), rogue key
        # (rsa/2048) and the CA family dedupe onto shared nodes
        self.assertEqual(algos["algo:rsa-2048"]["family"], "rsa")
        self.assertEqual(algos["algo:rsa-2048"]["key_size"], 2048)
        self.assertEqual(algos["algo:rsa-2048"]["label"], "RSA 2048")
        self.assertEqual(algos["algo:rsa-2048"]["quantum_vulnerable"],
                         risk.KB["rsa"]["qv"])
        self.assertEqual(algos["algo:rsa-3072"]["quantum_vulnerable"], True)
        self.assertEqual(algos["algo:ec-256"]["family"], "ec")
        self.assertEqual(algos["algo:ec-256"]["quantum_vulnerable"],
                         risk.KB["id-ecPublicKey"]["qv"])
        # one node per (family, key_size): rsa-2048 appears once
        rsa2048_sources = [e for e in self.edges(graph, "uses_algorithm")
                           if e["to"] == "algo:rsa-2048"]
        self.assertEqual(len(rsa2048_sources), 3)  # leaf cert, leaf key, rogue key

    # -- key_match ----------------------------------------------------------

    def test_key_match_edges(self):
        graph = self.build()
        key_match = self.edges(graph, "key_match")
        pairs = {(e["from"], e["to"]) for e in key_match}
        self.assertIn(("asset:" + self.leaf["location"],
                       "asset:" + self.leaf_key["location"]), pairs)
        self.assertIn(("asset:" + self.ca["location"],
                       "asset:" + self.ca_key["location"]), pairs)
        # the rogue key matches nothing -> no edge, no invented evidence
        self.assertFalse(any(e["to"] == "asset:" + self.rogue_key["location"]
                             for e in key_match))
        for e in key_match:
            self.assertTrue(e["evidence"].startswith("spki-sha256:"))
            self.assertEqual(len(e["evidence"]), len("spki-sha256:") + 12)

    # -- issued_by ----------------------------------------------------------

    def test_issued_by_edge_no_invented_ca_no_self_loop(self):
        graph = self.build()
        issued = self.edges(graph, "issued_by")
        self.assertEqual([(e["from"], e["to"]) for e in issued],
                         [("asset:" + self.leaf["location"],
                           "asset:" + self.ca["location"])])
        self.assertEqual(issued[0]["evidence"], "issuer-dn-match")
        # a self-signed certificate never issues itself (no self-loop)
        orphan_id = "asset:" + self.orphan["location"]
        self.assertFalse(any(e["from"] == orphan_id or e["to"] == orphan_id
                             for e in issued))

        # same inventory WITHOUT the CA certificate: the leaf's issuer DN
        # matches nothing -> no edge, and no CA node is ever invented
        no_ca_assets = [a for a in self.assets
                        if a["location"] != self.ca["location"]]
        no_ca_register = {k: v for k, v in self.register.items()
                          if k != self.ca["location"]}
        graph2 = self.build(assets=no_ca_assets, register=no_ca_register)
        self.assertEqual(self.edges(graph2, "issued_by"), [])
        ids = {n["id"] for n in graph2["nodes"]}
        self.assertFalse(any("root-ca" in i for i in ids))
        self.assertEqual(dependency.validate_graph(graph2), [])

    # -- serves ---------------------------------------------------------------

    def test_serves_edge(self):
        endpoint = dict(kind="tls-endpoint", location="127.0.0.1:9443",
                        algorithm="rsaEncryption", key_size=2048,
                        spki_sha256=self.leaf["spki_sha256"], source="tls")
        graph = self.build(assets=list(self.assets) + [endpoint])
        serves = self.edges(graph, "serves")
        self.assertEqual([(e["from"], e["to"]) for e in serves],
                         [("asset:127.0.0.1:9443",
                           "asset:" + self.leaf["location"])])
        self.assertTrue(serves[0]["evidence"].startswith("spki-sha256:"))

    # -- uses_algorithm ---------------------------------------------------------

    def test_uses_algorithm_exactly_one_per_asset(self):
        graph = self.build()
        asset_nodes = [n for n in graph["nodes"]
                       if n["type"] not in ("system", "algorithm")]
        uses = self.edges(graph, "uses_algorithm")
        counts = {}
        for e in uses:
            counts[e["from"]] = counts.get(e["from"], 0) + 1
        self.assertEqual(len(asset_nodes), len(self.assets))
        self.assertEqual(len(uses), len(self.assets))
        for n in asset_nodes:
            self.assertEqual(counts.get(n["id"]), 1, n["id"])
        for e in uses:
            self.assertEqual(e["evidence"], "inventory")

    # -- chains -------------------------------------------------------------------

    def test_chains_pairs_score_and_deadline_from_risk_results(self):
        graph = self.build()
        queue = risk.prioritize(self.assets, self.register)
        by_loc = {x["asset"]["location"]: x for x in queue}
        pairs = {(c["system"], c["path"][-1]) for c in graph["chains"]}
        self.assertEqual(pairs, {
            ("sys:test-leaf-system", "algo:rsa-2048"),
            ("sys:test-leaf-system", "algo:rsa-3072"),
            ("sys:test-root-of-trust", "algo:rsa-3072"),
        })
        chain = next(c for c in graph["chains"]
                     if c["system"] == "sys:test-leaf-system"
                     and c["path"][-1] == "algo:rsa-2048")
        leaf_result = by_loc[self.leaf["location"]]
        self.assertEqual(chain["score"], leaf_result["score"])
        self.assertEqual(chain["reasons"], leaf_result["reasons"])
        self.assertEqual(chain["deadline"], 2030)
        self.assertEqual(chain["trigger"], "quantum-deprecation")

    def test_chains_best_path_and_paths_count(self):
        graph = self.build()
        # two simple paths to algo:rsa-2048: via the certificate (uses) and
        # via the certificate -> matching key (key_match -> uses)
        chain = next(c for c in graph["chains"]
                     if c["system"] == "sys:test-leaf-system"
                     and c["path"][-1] == "algo:rsa-2048")
        self.assertEqual(chain["paths_count"], 2)
        # the certificate path scores higher than the unregistered key's
        # default context, so it is the reported path
        self.assertEqual(chain["path"],
                         ["sys:test-leaf-system",
                          "asset:" + self.leaf["location"], "algo:rsa-2048"])
        queue = risk.prioritize(self.assets, self.register)
        leaf_score = next(x["score"] for x in queue
                          if x["asset"]["location"] == self.leaf["location"])
        self.assertEqual(chain["score"], leaf_score)

    def test_chains_traverse_issued_by(self):
        graph = self.build()
        chain = next(c for c in graph["chains"]
                     if c["system"] == "sys:test-leaf-system"
                     and c["path"][-1] == "algo:rsa-3072")
        self.assertEqual(chain["path"],
                         ["sys:test-leaf-system",
                          "asset:" + self.leaf["location"],
                          "asset:" + self.ca["location"], "algo:rsa-3072"])
        # score/reasons come from the risk results of the TERMINAL asset (CA)
        queue = risk.prioritize(self.assets, self.register)
        ca_result = next(x for x in queue
                         if x["asset"]["location"] == self.ca["location"])
        self.assertEqual(chain["score"], ca_result["score"])
        self.assertEqual(chain["reasons"], ca_result["reasons"])
        # CA cert -> CA key gives a second simple path to the same algorithm
        self.assertEqual(chain["paths_count"], 2)
        # chains sorted by (score desc, system, path)
        scores = [c["score"] for c in graph["chains"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_no_chains_for_non_quantum_vulnerable_algorithms(self):
        pqc_asset = dict(kind="source-reference",
                         location=os.path.join(self.tmp, "pqc_pilot.go"),
                         algorithm="ml-kem", language="any", occurrences=1,
                         source="source")
        reg = dict(self.register)
        reg[pqc_asset["location"]] = dict(protects="pqc pilot system",
                                          sensitivity=5, horizon=2040,
                                          complexity=1)
        graph = self.build(assets=list(self.assets) + [pqc_asset], register=reg)
        algos = {n["id"]: n for n in graph["nodes"] if n["type"] == "algorithm"}
        self.assertIn("algo:ml-kem-null", algos)
        self.assertFalse(algos["algo:ml-kem-null"]["quantum_vulnerable"])
        self.assertIn("sys:pqc-pilot-system",
                      [n["id"] for n in graph["nodes"] if n["type"] == "system"])
        pairs = {(c["system"], c["path"][-1]) for c in graph["chains"]}
        self.assertFalse(any("ml-kem" in algo for _s, algo in pairs))

    # -- determinism + contract ----------------------------------------------------

    def test_determinism_contract_validation_and_serializability(self):
        g1 = self.build()
        g2 = self.build()
        self.assertEqual(g1["nodes"], g2["nodes"])
        self.assertEqual(g1["edges"], g2["edges"])
        self.assertEqual(g1["chains"], g2["chains"])
        self.assertNotEqual(g1["generated_at"], g2["generated_at"])  # only variable
        self.assertEqual(g1["schema"], "harch-crypto-dependency-graph/1.0")
        self.assertEqual(g1["engine"], "%s/%s" % (discovery.ENGINE_NAME,
                                                 discovery.ENGINE_VERSION))
        self.assertEqual(dependency.validate_graph(g1), [])
        keys = [(e["from"], e["to"], e["type"]) for e in g1["edges"]]
        self.assertEqual(keys, sorted(keys))
        # the document is plain JSON and the contract survives a round-trip
        doc = json.loads(json.dumps(g1))
        self.assertEqual(dependency.validate_graph(doc), [])
        for c in doc["chains"]:
            self.assertIsInstance(c["score"], int)
            self.assertIsInstance(c["paths_count"], int)
            self.assertEqual(c["deadline"], 2030)

    # -- validate_graph: the contract must actually REJECT violations -------

    def test_validate_graph_rejects_violations(self):
        graph = self.build()
        self.assertEqual(dependency.validate_graph(graph), [])
        good_nodes = [dict(n) for n in graph["nodes"]]
        good_edges = [dict(e) for e in graph["edges"]]
        good_chains = [dict(c) for c in graph["chains"]]

        def doc(nodes=None, edges=None, chains=None):
            return dict(schema=dependency.SCHEMA,
                        nodes=good_nodes if nodes is None else nodes,
                        edges=good_edges if edges is None else edges,
                        chains=good_chains if chains is None else chains)

        # bad schema
        self.assertTrue(dependency.validate_graph(
            dict(doc(), schema="other/0")))
        # dangling edge endpoint (node outside the graph)
        edges = [dict(e) for e in good_edges]
        edges[0]["to"] = "asset:not-in-the-graph"
        self.assertTrue(dependency.validate_graph(doc(edges=edges)))
        # unknown edge type
        edges = [dict(e) for e in good_edges]
        edges[0]["type"] = "guessed"
        self.assertTrue(dependency.validate_graph(doc(edges=edges)))
        # missing evidence
        edges = [dict(e) for e in good_edges]
        edges[0]["evidence"] = ""
        self.assertTrue(dependency.validate_graph(doc(edges=edges)))
        # duplicate node ids
        nodes = [dict(n) for n in good_nodes]
        nodes.append(dict(nodes[0]))
        self.assertTrue(dependency.validate_graph(doc(nodes=nodes)))
        # unsorted nodes
        nodes = [dict(n) for n in good_nodes]
        nodes[0], nodes[-1] = nodes[-1], nodes[0]
        self.assertTrue(dependency.validate_graph(doc(nodes=nodes)))
        # missing node id
        nodes = [dict(n) for n in good_nodes]
        nodes[3].pop("id", None)
        self.assertTrue(dependency.validate_graph(doc(nodes=nodes)))

        # chain violations: must start at a system, end at a q-v algorithm,
        # carry the IR 8547 deadline, and be sorted
        if good_chains:
            chains = [dict(c) for c in good_chains]
            chains[0]["deadline"] = 2031
            self.assertTrue(any("deadline" in e for e in
                                dependency.validate_graph(doc(chains=chains))))
            chains = [dict(c) for c in good_chains]
            chains[0]["trigger"] = "manual-review"
            self.assertTrue(any("trigger" in e for e in
                                dependency.validate_graph(doc(chains=chains))))
            chains = [dict(c) for c in good_chains]
            chains[0]["paths_count"] = 0
            self.assertTrue(any("paths_count" in e for e in
                                dependency.validate_graph(doc(chains=chains))))
            chains = [dict(c) for c in good_chains]
            if len(chains) > 1 and chains[0]["score"] < chains[-1]["score"]:
                chains[0], chains[-1] = chains[-1], chains[0]
                self.assertTrue(any("sorted" in e for e in
                                    dependency.validate_graph(doc(chains=chains))))

    # -- v0.1.0 inventories (no recorded evidence fields) --------------------------

    def test_legacy_inventory_fallback_derives_evidence_via_openssl(self):
        stripped = [{k: v for k, v in a.items()
                     if k not in ("spki_sha256", "issuer")} for a in self.assets]
        graph = dependency.build_graph(dict(assets=stripped), self.register)
        pairs = {(e["from"], e["to"]) for e in self.edges(graph, "key_match")}
        self.assertIn(("asset:" + self.leaf["location"],
                       "asset:" + self.leaf_key["location"]), pairs)
        issued = self.edges(graph, "issued_by")
        self.assertEqual([(e["from"], e["to"]) for e in issued],
                         [("asset:" + self.leaf["location"],
                           "asset:" + self.ca["location"])])


if __name__ == "__main__":
    unittest.main()

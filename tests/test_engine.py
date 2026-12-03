#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the Harch CryptoMap engine (stdlib unittest, no deps).

Run from the repository root:
    python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harch_crypto import discovery, risk, report  # noqa: E402


class TestKnowledgeBase(unittest.TestCase):
    def test_fips_standards_have_no_deadline(self):
        for key in ("ml-kem", "ml-dsa", "slh-dsa"):
            self.assertEqual(risk.NIST_DATES[risk.KB[key]["nist"]], None)

    def test_quantum_vulnerable_families_flagged(self):
        for key in ("rsa", "rsaEncryption", "id-ecPublicKey", "ed25519", "rs256", "es256", "dh"):
            self.assertTrue(risk.KB[key]["qv"], "%s should be quantum-vulnerable" % key)

    def test_symmetric_families_not_quantum_vulnerable(self):
        for key in ("aes", "hs256", "sha2", "sha-256"):
            self.assertFalse(risk.KB[key]["qv"], "%s should not be quantum-vulnerable" % key)


class TestClassify(unittest.TestCase):
    def test_certificate_algorithm(self):
        entry, key = risk.classify(dict(algorithm="rsaEncryption", signature="sha256WithRSAEncryption"))
        self.assertEqual(entry["family"], "rsa")
        self.assertTrue(entry["qv"])

    def test_signature_fallback(self):
        entry, key = risk.classify(dict(algorithm=None, signature="sha256WithRSAEncryption"))
        self.assertIsNotNone(entry)

    def test_prefix_fallback(self):
        entry, key = risk.classify(dict(algorithm="rsaes-oaep"))
        self.assertEqual(entry["family"], "rsa")

    def test_unknown_algorithm(self):
        entry, key = risk.classify(dict(algorithm="totally-new-scheme"))
        self.assertIsNone(entry)


class TestScore(unittest.TestCase):
    def test_pqc_scores_zero(self):
        r = risk.score(dict(algorithm="ml-kem"), dict(sensitivity=5, horizon=2040, complexity=3))
        self.assertEqual(r["score"], 0)
        self.assertIn("post-quantum standard", r["reasons"][0])

    def test_unknown_scores_zero_with_reason(self):
        r = risk.score(dict(algorithm="mystery-alg"), {})
        self.assertEqual(r["score"], 0)
        self.assertTrue(any("manual review" in x for x in r["reasons"]))

    def test_weak_key_detected(self):
        r = risk.score(dict(algorithm="rsa", key_size=1024), dict(sensitivity=3, horizon=2030, complexity=2))
        self.assertTrue(any("below the accepted minimum" in x for x in r["reasons"]))

    def test_hndl_detected(self):
        r = risk.score(dict(algorithm="rsa", key_size=2048), dict(sensitivity=3, horizon=2036, complexity=2))
        self.assertTrue(any("harvest-now-decrypt-later" in x for x in r["reasons"]))

    def test_determinism(self):
        a = dict(algorithm="rsa", key_size=1024, signature="sha1WithRSAEncryption")
        ctx = dict(sensitivity=5, horizon=2036, complexity=3)
        self.assertEqual(risk.score(a, ctx), risk.score(a, ctx))

    def test_context_clamped(self):
        r = risk.score(dict(algorithm="rsa", key_size=2048), dict(sensitivity=99, horizon=2026, complexity=0))
        # clamped to sens=5, comp=1; horizon < 2030 -> no HNDL weight
        self.assertEqual(r["score"], risk.W_QUANTUM + risk.W_SENSITIVITY * 5 + risk.W_COMPLEXITY * 1)

    def test_higher_context_scores_higher(self):
        a = dict(algorithm="rsa", key_size=2048)
        low = risk.score(a, dict(sensitivity=1, horizon=2026, complexity=1))["score"]
        high = risk.score(a, dict(sensitivity=5, horizon=2036, complexity=3))["score"]
        self.assertGreater(high, low)

    def test_priority_ordering_and_ranks(self):
        assets = [dict(algorithm="rsa", key_size=1024, location="/a"),
                  dict(algorithm="ml-kem", location="/b"),
                  dict(algorithm="aes", location="/c")]
        reg = {"/a": dict(sensitivity=5, horizon=2036, complexity=3)}
        q = risk.prioritize(assets, reg)
        scores = [x["score"] for x in q]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual([x["rank"] for x in q], [1, 2, 3])

    def test_summarize(self):
        assets = [dict(algorithm="rsa", key_size=2048, location="/a"),
                  dict(algorithm="ml-kem", location="/b")]
        q = risk.prioritize(assets, {"/a": dict(sensitivity=3, horizon=2032, complexity=2)})
        s = risk.summarize(q)
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["quantum_vulnerable"], 1)
        self.assertEqual(s["already_pqc"], 1)


class TestDiscoveryPure(unittest.TestCase):
    """Pure-regex parts of discovery, no filesystem needed."""

    def test_jwt_regex(self):
        m = discovery.JWT_RE.search("token eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig here")
        self.assertIsNotNone(m)

    def test_jwk_regex(self):
        m = discovery.JWK_RE.search('{"kty":"EC","crv":"P-256","alg":"ES256"}')
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "EC")

    def test_source_patterns_rsa_python(self):
        rx = next(r for alg, lang, r in discovery.SOURCE_PATTERNS
                  if alg == "rsa" and lang == "python")
        self.assertTrue(rx.search("key = rsa.generate_private_key(public_exponent=65537)"))

    def test_source_patterns_ml_kem(self):
        rx = next(r for alg, lang, r in discovery.SOURCE_PATTERNS if alg == "ml-kem")
        self.assertTrue(rx.search("// uses ML-KEM-768 (FIPS 203)"))

    def test_cbom_structure(self):
        cbom = discovery.to_cbom([dict(kind="certificate", location="/x",
                                       algorithm="rsaEncryption", key_size=2048)])
        self.assertTrue(cbom["schema"].startswith("harch-cryptomap-cbom"))
        self.assertEqual(cbom["assets"][0]["keySize"], 2048)
        self.assertEqual(cbom["assets"][0]["kind"], "certificate")


class TestReport(unittest.TestCase):
    def test_markdown_sections(self):
        import tempfile
        queue = risk.prioritize(
            [dict(algorithm="rsa", key_size=1024, location="/legacy.pem")],
            {"/legacy.pem": dict(protects="legacy flows", sensitivity=5, horizon=2036, complexity=3)})
        with tempfile.NamedTemporaryFile(suffix=".md", delete=False) as f:
            path = f.name
        try:
            report.export_markdown(dict(assets=[]), queue, path)
            txt = open(path, encoding="utf-8").read()
            for section in ("Executive summary", "Inventory", "Priority queue",
                            "Dependencies", "roadmap"):
                self.assertIn(section, txt)
            self.assertIn("defensive", txt)
        finally:
            os.unlink(path)


class TestDNNormalization(unittest.TestCase):
    """subject/issuer DNs must compare equal whatever the openssl build
    prints (3.0.x pads ' = ', 3.4+ is compact) — the lab CA check and the
    issued_by edge matching depend on it (found on CI runners, 2026-12-03)."""

    def test_openssl_30_padded_and_34_compact_compare_equal(self):
        a = discovery.norm_dn("issuer=CN = lab-root-ca.harch")
        b = discovery.norm_dn("issuer=CN=lab-root-ca.harch")
        self.assertEqual(a, b)
        self.assertEqual(a, "CN=lab-root-ca.harch")

    def test_multi_rdn_label_stripping_and_empties(self):
        self.assertEqual(discovery.norm_dn("subject=C = MA, O = Harch, CN = ca"),
                         "C=MA, O=Harch, CN=ca")
        self.assertEqual(discovery.norm_dn("subject=CN=portal.lab.harch"),
                         "CN=portal.lab.harch")
        self.assertEqual(discovery.norm_dn("issuer = CN = ca"), "CN=ca")
        self.assertEqual(discovery.norm_dn(""), "")
        self.assertEqual(discovery.norm_dn(None), "")


if __name__ == "__main__":
    unittest.main()

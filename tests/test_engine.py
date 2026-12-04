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

    def test_parameterized_pqc_names_resolve_to_families(self):
        # alignement coordonné 2026-12-05 (roadmap rank 4) : ml-kem-768 /
        # ml-dsa-65 / slh-dsa-sha2-256s doivent rejoindre leur famille PQC
        # (pqc_standard) au lieu de tomber sur « unknown » — et rester
        # identiques au port TS de harch-cryptomap (vecteurs de parité).
        vectors = [
            ("ml-kem-768", "ml-kem"), ("ml-kem-1024", "ml-kem"),
            ("ml-dsa-65", "ml-dsa"), ("ml-dsa-87", "ml-dsa"),
            ("slh-dsa-sha2-256s", "slh-dsa"), ("slh-dsa-shake-128s", "slh-dsa"),
        ]
        for name, family in vectors:
            entry, key = risk.classify(dict(algorithm=name))
            self.assertIsNotNone(entry, name)
            self.assertEqual(entry["family"], family, name)
            self.assertEqual(entry["nist"], "pqc_standard", name)
            self.assertFalse(entry["qv"], name)

    def test_hybrid_tls_group_name_stays_unclassified(self):
        # X25519MLKEM768 (groupe TLS hybride, sans séparateur) : aucune
        # famille préfixe ne s'applique — décision de couche transport,
        # pas une famille de KB. L'engine reste « unknown » dessus.
        entry, key = risk.classify(dict(algorithm="x25519mlkem768"))
        self.assertTrue(entry is None or entry["nist"] == "unknown")


class TestScore(unittest.TestCase):
    def test_pqc_scores_zero(self):
        r = risk.score(dict(algorithm="ml-kem"), dict(sensitivity=5, horizon=2040, complexity=3))
        self.assertEqual(r["score"], 0)
        self.assertIn("post-quantum standard", r["reasons"][0])

    def test_sha1_signed_certificate_gets_wsha1(self):
        """A certificate SIGNED with sha1WithRSAEncryption carries SHA-1 in
        its signature path — W_SHA1 applies even though classify() maps the
        asset to the (quantum-scored) rsa family (regression: 0.2.0 and
        earlier silently skipped it)."""
        r = risk.score(dict(algorithm="rsaEncryption", key_size=2048,
                            signature="sha1WithRSAEncryption"),
                       dict(sensitivity=3, horizon=2032, complexity=2))
        base = (risk.W_QUANTUM + risk.W_SENSITIVITY * 3 + risk.W_HNDL
                + risk.W_HNDL_2035 + risk.W_COMPLEXITY * 2)
        self.assertEqual(r["score"], base + risk.W_SHA1)
        self.assertTrue(any("SHA-1 in the signature path" in x for x in r["reasons"]))

    def test_md5_signed_certificate_gets_wbroken(self):
        """MD5 signatures are classically broken (chosen-prefix collisions,
        2008 rogue-CA demonstration) — W_BROKEN even on an RSA cert."""
        r = risk.score(dict(algorithm="rsaEncryption", key_size=2048,
                            signature="md5WithRSAEncryption"),
                       dict(sensitivity=3, horizon=2032, complexity=2))
        self.assertTrue(any("MD5 in the signature path" in x for x in r["reasons"]))
        base = (risk.W_QUANTUM + risk.W_SENSITIVITY * 3 + risk.W_HNDL
                + risk.W_HNDL_2035 + risk.W_COMPLEXITY * 2)
        self.assertEqual(r["score"], base + risk.W_BROKEN)

    def test_md5_reference_is_broken_family(self):
        """A bare MD5 reference classifies as the broken md5 family — one
        W_BROKEN (the signature-path MD5 check must not double-count it)."""
        r = risk.score(dict(algorithm="md5"), dict(sensitivity=3, horizon=2032, complexity=2))
        self.assertEqual(r["score"], risk.W_BROKEN + risk.W_SENSITIVITY * 3
                         + risk.W_HNDL + risk.W_HNDL_2035 + risk.W_COMPLEXITY * 2)
        self.assertEqual(r["deadline"], risk.NIST_DATES["broken"])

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

    def test_horizon_exceeding_the_deadline_is_flagged(self):
        """Covers the 'confidentiality horizon exceeds the disallowance
        date' branch: horizon 2040 > deadline 2030 -> extra W_HNDL_2035."""
        low = risk.score(dict(algorithm="rsa", key_size=2048),
                         dict(sensitivity=3, horizon=2030, complexity=2))
        high = risk.score(dict(algorithm="rsa", key_size=2048),
                           dict(sensitivity=3, horizon=2040, complexity=2))
        self.assertEqual(high["score"] - low["score"],
                         risk.W_HNDL_2035 + risk.W_HNDL_2035)  # >=2035 then >deadline
        self.assertTrue(any("exceeds the mechanism's disal" in x for x in high["reasons"]))
        self.assertFalse(any("exceeds the mechanism's disal" in x for x in low["reasons"]))

    def test_dsa_and_x25519_families_quantum_vulnerable(self):
        for key in ("dsa", "ssh-dss", "x25519", "x448", "ed448"):
            self.assertTrue(risk.KB[key]["qv"], "%s should be quantum-vulnerable" % key)
        # DSA below 2048 bits is a weak key (it is NOT an ec key)
        r = risk.score(dict(algorithm="dsa", key_size=1024),
                       dict(sensitivity=3, horizon=2030, complexity=2))
        self.assertTrue(any("below the accepted minimum (2048) for dsa" in x
                            for x in r["reasons"]))

    def test_priority_ordering_and_ranks(self):
        assets = [dict(algorithm="rsa", key_size=1024, location="/a"),
                  dict(algorithm="ml-kem", location="/b"),
                  dict(algorithm="aes", location="/c")]
        reg = {"/a": dict(sensitivity=5, horizon=2036, complexity=3)}
        q = risk.prioritize(assets, reg)
        scores = [x["score"] for x in q]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual([x["rank"] for x in q], [1, 2, 3])

    def test_tie_break_is_canonical_not_input_order(self):
        """Chantier 46: equal scores order by (location, id), never by input
        order — the queue must not depend on filesystem scan order."""
        def asset(loc):
            return dict(algorithm="rsa", key_size=2048, location=loc)
        reg = {"/a": dict(sensitivity=3, horizon=2032, complexity=2),
               "/b": dict(sensitivity=3, horizon=2032, complexity=2)}
        q_ab = risk.prioritize([asset("/a"), asset("/b")], reg)
        q_ba = risk.prioritize([asset("/b"), asset("/a")], reg)
        self.assertEqual([x["asset"]["location"] for x in q_ab], ["/a", "/b"])
        self.assertEqual([x["asset"]["location"] for x in q_ba], ["/a", "/b"])
        self.assertEqual([x["rank"] for x in q_ba], [1, 2])

    def test_tie_break_falls_back_to_id_when_no_location(self):
        a = dict(algorithm="rsa", key_size=2048, id="k2")
        b = dict(algorithm="rsa", key_size=2048, id="k1")
        q = risk.prioritize([a, b], {})
        self.assertEqual([x["asset"]["id"] for x in q], ["k1", "k2"])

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

    def test_canonical_order_is_input_order_independent(self):
        """Chantier 46: the inventory order must not depend on filesystem
        walk order — (location, kind, algorithm, key_size, id) is a total
        order over assets."""
        def a(loc, kind="certificate", algo="rsa"):
            return dict(location=loc, kind=kind, algorithm=algo)
        assets_ab = [a("/b"), dict(location="/a", kind="private-key",
                                   algorithm="ec"), a("/a")]
        got = discovery.canonical_order(assets_ab)
        locs = [(x["location"], x["kind"]) for x in got]
        self.assertEqual(locs, [("/a", "certificate"), ("/a", "private-key"),
                                ("/b", "certificate")])

    def test_canonical_order_same_location_breaks_by_algorithm(self):
        # legacy_gateway.js emits two source-reference assets (rsa, sha1)
        x = discovery.canonical_order([dict(location="/f.js", kind="source-reference",
                                             algorithm="sha1"),
                                       dict(location="/f.js", kind="source-reference",
                                            algorithm="rsa")])
        self.assertEqual([a["algorithm"] for a in x], ["rsa", "sha1"])

    def test_curve_only_jwk_classifies_as_ec(self):
        """Chantier 49 / finding 4: a JWK with crv but no alg is captured
        with the curve name as its algorithm — it must classify onto the ec
        family (quantum-vulnerable), not score 0 as "unknown"."""
        for name in ("P-256", "P-384", "P-521", "secp256r1", "prime256v1",
                      "secp256k1", "secp384r1", "secp521r1"):
            entry, key = risk.classify(dict(algorithm=name))
            self.assertEqual(entry["family"], "ec", name)
            self.assertTrue(entry["qv"], name)
            self.assertEqual(entry["nist"], "deprecated_2030", name)
        r = risk.score(dict(algorithm="P-256"), dict(sensitivity=3,
                                                     horizon=2032,
                                                     complexity=2))
        self.assertTrue(any("quantum-vulnerable" in x for x in r["reasons"]))
        self.assertEqual(r["deadline"], 2030)
        self.assertGreater(r["score"], 0)
        # no key_size captured for a crv-only JWK — no weak-key claim, but
        # the mechanism is still flagged
        self.assertFalse(any("below the accepted minimum" in x
                             for x in r["reasons"]))

    def test_jwt_regex(self):
        m = discovery.JWT_RE.search("token eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig here")
        self.assertIsNotNone(m)

    def test_jwk_regex(self):
        m = discovery.JWK_RE.search('{"kty":"EC","crv":"P-256","alg":"ES256"}')
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "EC")

    def test_jwk_regex_compact_json(self):
        """Compact (space-free) JWK JSON used to capture garbage beyond the
        closing quote — the value class must exclude quotes and whitespace,
        whatever the JSON spacing."""
        m = discovery.JWK_RE.search(
            '{"kty":"EC","crv":"P-256","alg":"ES256","x":"a","use":"sig"}')
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "EC")
        self.assertEqual(m.group(2), "ES256")
        spaced = discovery.JWK_RE.search(
            '{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig"}')
        self.assertEqual(spaced.group(2), "ES256")

    def test_md5_source_reference_collected(self):
        rx = next(r for alg, lang, r in discovery.SOURCE_PATTERNS if alg == "md5")
        self.assertTrue(rx.search("const h = require('crypto').createHash('md5')"))
        self.assertTrue(rx.search("// legacy MD5 digest"))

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

    def test_openssl_compat_slash_format_compares_equal(self):
        """openssl 1.1.x/LibreSSL print the slash-separated 'compat' DN
        ('/CN=ca/O=org'); it must compare equal to the modern one-line form
        (same class of fragility as the padded-vs-compact 3.0/3.4 fix)."""
        compat = discovery.norm_dn("issuer=/CN=lab-root-ca.harch/O=Harch")
        oneline = discovery.norm_dn("issuer=CN=lab-root-ca.harch, O=Harch")
        self.assertEqual(compat, oneline)
        self.assertEqual(compat, "CN=lab-root-ca.harch, O=Harch")
        # an escaped '/' inside a value is not a separator (both formats
        # escape it the same way, so it compares equal too)
        esc_compat = discovery.norm_dn(r"subject=/CN=a\/b/O=Harch")
        esc_oneline = discovery.norm_dn(r"subject=CN=a\/b, O=Harch")
        self.assertEqual(esc_compat, esc_oneline)
        self.assertEqual(esc_compat, r"CN=a\/b, O=Harch")


class TestCertfileKeyTypes(unittest.TestCase):
    """openssl-generated keys of every family the certfile collector must
    distinguish. Since openssl 3.x 'openssl ec' parses ANY key type, the
    collector must not label Ed25519/X25519/DSA keys as 'ec' (regression:
    0.2.0 and earlier misclassified all three)."""

    @classmethod
    def setUpClass(cls):
        import shutil
        import subprocess
        import tempfile
        cls.tmp = tempfile.mkdtemp(prefix="harch-keys-test-")
        d = cls.tmp

        def sh(args):
            p = subprocess.run(args, capture_output=True)
            if p.returncode != 0:
                raise RuntimeError("%s failed: %s" % (
                    " ".join(args), p.stderr.decode()[:200]))

        sh(["openssl", "genpkey", "-algorithm", "ed25519", "-out", d + "/ed25519.key"])
        sh(["openssl", "genpkey", "-algorithm", "x25519", "-out", d + "/x25519.key"])
        sh(["openssl", "genrsa", "-out", d + "/rsa.key", "2048"])
        sh(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
            "-out", d + "/ec.key"])
        sh(["openssl", "dsaparam", "-out", d + "/dsa_params.pem", "1024"])
        sh(["openssl", "gendsa", "-out", d + "/dsa.key", d + "/dsa_params.pem"])
        cls._shutil = shutil

    @classmethod
    def tearDownClass(cls):
        cls._shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_key_algorithm_per_type(self):
        by_suffix = {}
        for a in discovery.collect_certfiles([self.tmp]):
            by_suffix[os.path.basename(a["location"])] = a
        self.assertEqual(by_suffix["ed25519.key"]["algorithm"], "ed25519")
        self.assertEqual(by_suffix["x25519.key"]["algorithm"], "x25519")
        self.assertEqual(by_suffix["rsa.key"]["algorithm"], "rsa")
        self.assertEqual(by_suffix["rsa.key"]["key_size"], 2048)
        self.assertEqual(by_suffix["ec.key"]["algorithm"], "ec")
        self.assertEqual(by_suffix["ec.key"]["curve"], "prime256v1")
        self.assertEqual(by_suffix["dsa.key"]["algorithm"], "dsa")
        self.assertEqual(by_suffix["dsa.key"]["key_size"], 1024)
        for a in by_suffix.values():
            self.assertEqual(a["kind"], "private-key")
            self.assertRegex(a["spki_sha256"], r"^[0-9a-f]{64}$")

    def test_ed25519_and_dsa_classify_quantum_vulnerable(self):
        by_suffix = {os.path.basename(a["location"]): a
                     for a in discovery.collect_certfiles([self.tmp])}
        for name in ("ed25519.key", "x25519.key", "dsa.key"):
            entry, _ = risk.classify(by_suffix[name])
            self.assertIsNotNone(entry, name)
            self.assertTrue(entry["qv"], "%s must be quantum-vulnerable" % name)
        # DSA-1024 is a weak key (min 2048), Ed25519 has no size line at all
        r = risk.score(by_suffix["dsa.key"], dict(sensitivity=3, horizon=2030, complexity=2))
        self.assertTrue(any("below the accepted minimum" in x for x in r["reasons"]))
        self.assertFalse(any("below the accepted minimum" in x
                             for x in risk.score(by_suffix["ed25519.key"],
                                                 dict(sensitivity=3, horizon=2030,
                                                      complexity=2))["reasons"]))


if __name__ == "__main__":
    unittest.main()

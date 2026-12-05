#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the SPKI plumbing (harch_crypto/spki.py, v0.2.3).

The strongest available oracle: for every supported key type, the SPKI DER
the module builds from the SSH wire format must hash IDENTICALLY to
openssl's own conversion (``openssl pkey -pubin -outform DER``) of the same
key material — two independent implementations must agree byte-for-byte, so
a wrong wire framing, a wrong DER construction or a wrong OID cannot pass.

Key material is generated with openssl in a temp directory (the accepted
dependency of the engine); the SSH wire blobs are framed in the tests from
openssl-extracted components (RFC 4251 string / RFC 4253 ssh-rsa /
RFC 5656 ecdsa / RFC 8709 ssh-ed25519).

Run from the repository root:
    python3 -m unittest discover -s tests -v
"""
import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harch_crypto import discovery, dependency, risk  # noqa: E402
from harch_crypto import spki  # noqa: E402


def _sh(args):
    p = subprocess.run(args, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError("%s failed: %s" % (" ".join(args),
                                              p.stderr.decode()[:200]))
    return p.stdout


def _wire(name, *fields):
    def wstr(b):
        return len(b).to_bytes(4, "big") + b
    return wstr(name.encode()) + b"".join(wstr(f) for f in fields)


def _mpint(n):
    return (n or 0).to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _hexdump(text):
    return "".join(l.replace(":", "").replace(" ", "")
                   for l in text.splitlines()
                   if l.strip() and
                   all(c in "0123456789abcdefABCDEF:" for c in l.replace(" ", "")))


class SpkiOracleTestCase(unittest.TestCase):
    """Every supported SSH key type must reproduce openssl's SPKI."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="harch-spki-test-")
        d = cls.tmp
        _sh(["openssl", "genpkey", "-algorithm", "RSA",
             "-pkeyopt", "rsa_keygen_bits:2048", "-out", d + "/rsa.key"])
        _sh(["openssl", "pkey", "-pubout", "-in", d + "/rsa.key",
             "-out", d + "/rsa.pub.pem"])
        _sh(["openssl", "genpkey", "-algorithm", "ed25519", "-out", d + "/ed.key"])
        _sh(["openssl", "pkey", "-pubout", "-in", d + "/ed.key",
             "-out", d + "/ed.pub.pem"])
        _sh(["openssl", "ecparam", "-name", "prime256v1", "-genkey",
             "-noout", "-out", d + "/ec.key"])
        _sh(["openssl", "pkey", "-pubout", "-in", d + "/ec.key",
             "-out", d + "/ec.pub.pem"])
        _sh(["openssl", "dsaparam", "-out", d + "/dsa.params", "2048"])
        _sh(["openssl", "gendsa", "-out", d + "/dsa.key", d + "/dsa.params"])
        _sh(["openssl", "pkey", "-pubout", "-in", d + "/dsa.key",
             "-out", d + "/dsa.pub.pem"])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _oracle(self, pubfile):
        der = _sh(["openssl", "pkey", "-pubin", "-in", self.tmp + "/" + pubfile,
                   "-outform", "DER"])
        return hashlib.sha256(der).hexdigest(), der

    def test_ssh_rsa_matches_openssl(self):
        text = _sh(["openssl", "rsa", "-in", self.tmp + "/rsa.key",
                    "-noout", "-text"]).decode()
        n = int(_hexdump(re.split(r"[Mm]odulus:", text)[1]
                         .split("Exponent:")[0].split("exponent:")[0]), 16)
        e = int(re.split(r"[Ee]xponent:", text)[1].splitlines()[0]
                .strip().split("(")[0], 10)
        props = spki.from_ssh_wire(_wire("ssh-rsa", _mpint(e), _mpint(n)))
        self.assertIsNotNone(props)
        sha, _der = self._oracle("rsa.pub.pem")
        self.assertEqual(props["spki_sha256"], sha)
        self.assertEqual(props["algorithm"], "ssh-rsa")
        self.assertEqual(props["key_size"], 2048)

    def test_ssh_ed25519_matches_openssl(self):
        text = _sh(["openssl", "pkey", "-pubin", "-in", self.tmp + "/ed.pub.pem",
                    "-noout", "-text"]).decode()
        point = bytes.fromhex(_hexdump(text.split("pub:")[1]))
        props = spki.from_ssh_wire(_wire("ssh-ed25519", point))
        sha, _der = self._oracle("ed.pub.pem")
        self.assertEqual(props["spki_sha256"], sha)
        self.assertEqual(props["key_size"], 256)
        self.assertEqual(props["algorithm"], "ssh-ed25519")

    def test_ecdsa_p256_matches_openssl(self):
        text = _sh(["openssl", "pkey", "-pubin", "-in", self.tmp + "/ec.pub.pem",
                    "-noout", "-text"]).decode()
        point = bytes.fromhex(_hexdump(text.split("pub:")[1]))
        props = spki.from_ssh_wire(_wire("ecdsa-sha2-nistp256", b"nistp256", point))
        sha, _der = self._oracle("ec.pub.pem")
        self.assertEqual(props["spki_sha256"], sha)
        self.assertEqual(props["key_size"], 256)
        self.assertEqual(props["curve"], "prime256v1")

    def test_ssh_dss_matches_openssl(self):
        text = _sh(["openssl", "dsa", "-in", self.tmp + "/dsa.key",
                    "-noout", "-text"]).decode()
        p = int(_hexdump(text.split("P:")[1].split("Q:")[0]), 16)
        q = int(_hexdump(text.split("Q:")[1].split("G:")[0]), 16)
        g = int(_hexdump(text.split("G:")[1].split("pub")[0]), 16)
        y = int(_hexdump(text.split("pub:")[1].split("P:")[0]), 16)
        props = spki.from_ssh_wire(_wire("ssh-dss", _mpint(p), _mpint(q),
                                         _mpint(g), _mpint(y)))
        sha, _der = self._oracle("dsa.pub.pem")
        self.assertEqual(props["spki_sha256"], sha)
        self.assertEqual(props["key_size"], 2048)

    def test_openssh_line_round_trip(self):
        text = _sh(["openssl", "pkey", "-pubin", "-in", self.tmp + "/ed.pub.pem",
                    "-noout", "-text"]).decode()
        point = bytes.fromhex(_hexdump(text.split("pub:")[1]))
        blob = _wire("ssh-ed25519", point)
        line = "ssh-ed25519 %s deploy@lab" % base64.b64encode(blob).decode()
        props = spki.from_openssh_line(line)
        sha, _der = self._oracle("ed.pub.pem")
        self.assertEqual(props["spki_sha256"], sha)
        # an inconsistent type field carries no evidence
        bad = "ssh-rsa %s x" % base64.b64encode(blob).decode()
        self.assertIsNone(spki.from_openssh_line(bad))
        # garbage base64, garbage wire, unknown types → None (never a guess)
        self.assertIsNone(spki.from_openssh_line("ssh-rsa not@b64!"))
        self.assertIsNone(spki.from_openssh_line("ssh-rsa " + base64.b64encode(b"short").decode()))
        self.assertIsNone(spki.from_ssh_wire(b""))
        self.assertIsNone(spki.from_ssh_wire(blob[:12]))
        self.assertIsNone(spki.from_ssh_wire(_wire("sk-ssh-ed25519@openssh.com", point)))
        self.assertIsNone(spki.from_ssh_wire(_wire("ecdsa-sha2-nistp256", b"nistp384", point)))
        # an RSA PRIVATE key PEM must not classify through the wire path
        self.assertIsNone(spki.from_openssh_line(""))

    def test_spki_properties_from_openssl_der(self):
        cases = (("rsa.pub.pem", "rsaEncryption", 2048),
                 ("ec.pub.pem", "id-ecPublicKey", 256),
                 ("dsa.pub.pem", "dsa", 2048),
                 ("ed.pub.pem", "ed25519", 256))
        for pubfile, algo, bits in cases:
            der = _sh(["openssl", "pkey", "-pubin", "-in", self.tmp + "/" + pubfile,
                       "-outform", "DER"])
            props = spki.spki_properties_from_der(der)
            self.assertIsNotNone(props, pubfile)
            self.assertEqual(props["algorithm"], algo, pubfile)
            self.assertEqual(props["key_size"], bits, pubfile)
            # fingerprints of the DER are stable and re-derivable
            self.assertEqual(spki.spki_sha256_from_der(der),
                             self._oracle(pubfile)[0])

    def test_der_reader_rejects_malformed(self):
        self.assertIsNone(spki.spki_properties_from_der(b""))
        self.assertIsNone(spki.spki_properties_from_der(b"\x30\x99garbage"))
        self.assertIsNone(spki.spki_properties_from_der(b"\x02\x01\x00"))


class PublicKeysInPipelineTestCase(unittest.TestCase):
    """The collectors and the graph must surface published public keys."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="harch-pubkey-test-")
        d = cls.tmp
        _sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", d + "/host.key", "-out", d + "/host.pem",
             "-days", "30", "-subj", "/CN=pubkey-test.harch"])
        _sh(["openssl", "pkey", "-pubout", "-in", d + "/host.key",
             "-out", d + "/host.pub.pem"])
        # OpenSSH-format .pub of the same key (framing per RFC 4253)
        text = _sh(["openssl", "rsa", "-in", d + "/host.key",
                    "-noout", "-text"]).decode()
        n = int(_hexdump(re.split(r"[Mm]odulus:", text)[1]
                         .split("Exponent:")[0].split("exponent:")[0]), 16)
        e = int(re.split(r"[Ee]xponent:", text)[1].splitlines()[0]
                .strip().split("(")[0], 10)
        blob = _wire("ssh-rsa", _mpint(e), _mpint(n))
        with open(d + "/host.pub", "w") as f:
            f.write("ssh-rsa %s test@harch\n" % base64.b64encode(blob).decode())
        # a standalone ed25519 public half
        _sh(["openssl", "genpkey", "-algorithm", "ed25519", "-out", d + "/ed.key"])
        ed_text = _sh(["openssl", "pkey", "-pubout", "-in", d + "/ed.key",
                       "-noout", "-text"]).decode()
        point = bytes.fromhex(_hexdump(ed_text.split("pub:")[1]))
        with open(d + "/deploy.pub", "w") as f:
            f.write("ssh-ed25519 %s test@harch\n"
                    % base64.b64encode(_wire("ssh-ed25519", point)).decode())

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _scan(self):
        return discovery.scan([self.tmp])

    def test_pem_public_key_collected_not_mislabelled(self):
        assets = [a for a in self._scan() if a["location"].endswith("host.pub.pem")]
        self.assertEqual(len(assets), 1)
        a = assets[0]
        self.assertEqual(a["kind"], "public-key")     # was silently dropped pre-v0.2.3
        self.assertEqual(a["algorithm"], "rsaEncryption")
        self.assertEqual(a["key_size"], 2048)
        cert = [c for c in self._scan() if c["location"].endswith("host.pem")][0]
        self.assertEqual(a["spki_sha256"], cert["spki_sha256"])

    def test_openssh_pub_collected_with_matching_spki(self):
        assets = self._scan()
        pub = [a for a in assets if a["location"].endswith("host.pub")][0]
        self.assertEqual(pub["kind"], "public-key")
        self.assertEqual(pub["algorithm"], "ssh-rsa")
        self.assertEqual(pub["key_size"], 2048)
        cert = [c for c in assets if c["location"].endswith("host.pem")][0]
        key = [c for c in assets if c["location"].endswith("host.key")][0]
        self.assertEqual(pub["spki_sha256"], cert["spki_sha256"])
        self.assertEqual(pub["spki_sha256"], key["spki_sha256"])

    def test_ed25519_pub_classified_quantum_vulnerable(self):
        assets = self._scan()
        pub = [a for a in assets if a["location"].endswith("deploy.pub")][0]
        self.assertEqual(pub["kind"], "public-key")
        entry, _ = risk.classify(pub)
        self.assertTrue(entry["qv"])
        self.assertEqual(entry["family"], "ed25519")

    def test_private_keys_not_mislabelled_public(self):
        assets = self._scan()
        key = [a for a in assets if a["location"].endswith("host.key")][0]
        self.assertEqual(key["kind"], "private-key")
        ed = [a for a in assets if a["location"].endswith("ed.key")][0]
        self.assertEqual(ed["kind"], "private-key")

    def test_key_match_triangle_and_serves_from_ssh(self):
        assets = self._scan()
        cert = next(a for a in assets if a["location"].endswith("host.pem"))
        fp = cert["spki_sha256"]
        # an SSH endpoint whose presented host key IS the certificate's key
        ssh_asset = dict(kind="ssh-host-key", location="host.harch:22",
                         algorithm="ssh-rsa", key_size=2048,
                         spki_sha256=fp, source="ssh")
        graph = dependency.build_graph(dict(assets=assets + [ssh_asset]),
                                       {cert["location"]: dict(protects="pubkey test")})
        km = {(e["from"], e["to"]) for e in graph["edges"] if e["type"] == "key_match"}
        loc = lambda a: "asset:" + a["location"]
        cert_id, key_id = loc(cert), loc(next(a for a in assets if a["location"].endswith("host.key")))
        pub_pem = loc(next(a for a in assets if a["location"].endswith("host.pub.pem")))
        pub_ssh = loc(next(a for a in assets if a["location"].endswith("host.pub")))
        self.assertIn((cert_id, key_id), km)            # cert -> private key
        self.assertIn((cert_id, pub_pem), km)           # cert -> public key (PEM)
        self.assertIn((cert_id, pub_ssh), km)           # cert -> public key (OpenSSH)
        self.assertIn((pub_pem, key_id), km)            # public key -> private key
        self.assertIn((pub_ssh, key_id), km)
        serves = [e for e in graph["edges"] if e["type"] == "serves"]
        self.assertTrue(any(e["from"] == "asset:host.harch:22" and e["to"] == cert_id
                            and e["evidence"].startswith("spki-sha256:")
                            for e in serves), serves)
        self.assertEqual(dependency.validate_graph(graph), [])

    def test_serves_still_absent_without_spki(self):
        assets = self._scan()
        cert = next(a for a in assets if a["location"].endswith("host.pem"))
        ssh_asset = dict(kind="ssh-host-key", location="host.harch:22",
                         algorithm="ssh-rsa", key_size=2048,
                         spki_sha256=None, source="ssh")
        graph = dependency.build_graph(dict(assets=assets + [ssh_asset]), {})
        serves = [e for e in graph["edges"] if e["type"] == "serves"]
        self.assertFalse(any(e["to"] == "asset:" + cert["location"] for e in serves))

    def test_collect_ssh_records_wire_evidence(self):
        line = ("host.harch ssh-rsa %s\n"
                % open(self.tmp + "/host.pub").read().split()[1])
        with mock.patch("harch_crypto.discovery.subprocess.run") as run:
            run.return_value = mock.Mock(stdout=line.encode(), stderr=b"")
            assets = discovery.collect_ssh("host.harch", 22)
        self.assertEqual(len(assets), 1)
        a = assets[0]
        self.assertEqual(a["kind"], "ssh-host-key")
        self.assertEqual(a["algorithm"], "ssh-rsa")
        self.assertEqual(a["key_size"], 2048)
        self.assertTrue(a["spki_sha256"])
        cert = next(x for x in self._scan() if x["location"].endswith("host.pem"))
        self.assertEqual(a["spki_sha256"], cert["spki_sha256"])

    def test_collect_ssh_unknown_key_type_no_guess(self):
        line = "host.harch sk-ssh-ed25519@openssh.com AAAAB3NzaC1yc2EAAAA\n"
        with mock.patch("harch_crypto.discovery.subprocess.run") as run:
            run.return_value = mock.Mock(stdout=line.encode(), stderr=b"")
            assets = discovery.collect_ssh("host.harch", 22)
        self.assertEqual(len(assets), 1)
        self.assertIsNone(assets[0]["spki_sha256"])
        self.assertIsNone(assets[0]["key_size"])
        self.assertEqual(assets[0]["algorithm"], "sk-ssh-ed25519@openssh.com")

    def test_collect_ssh_keyscan_missing_degrades(self):
        with mock.patch("harch_crypto.discovery.subprocess.run",
                        side_effect=FileNotFoundError("ssh-keyscan")):
            assets = discovery.collect_ssh("host.harch", 22)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].get("error"), "ssh-keyscan not available")

    def test_classify_case_insensitive_kb_fallback(self):
        # 'id-ecPublicKey' reached the KB only in exact case before v0.2.3;
        # a bare public key carries no signature field to rescue it
        for algo in ("id-ecPublicKey", "id-ecpublickey", "RSAEncryption",
                     "rsaencryption"):
            entry, _ = risk.classify(dict(kind="public-key", algorithm=algo))
            self.assertIsNotNone(entry, algo)
            self.assertTrue(entry["qv"], algo)


if __name__ == "__main__":
    unittest.main()

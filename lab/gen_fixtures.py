#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab fixture generator for the Harch CryptoMap engine.

Generates, under lab/out/fixtures/ (gitignored — nothing generated is
committed):
  - a lab ROOT CA (RSA-3072, CN=lab-root-ca.harch) that signs the RSA leaf
    certificates, so the dependency graph has real issuer chains
  - leaf certificates: RSA-1024 (undersized), RSA-2048, ECDSA P-256 —
    key material, algorithms, key sizes, subjects and self/CA signature
    fields are the same as in v0.1.0, so existing risk scores do not change
    (deliberate deviation: the ECDSA leaf stays SELF-SIGNED — signing it with
    the RSA CA would change its signature field to sha256WithRSAEncryption,
    which the parity-locked risk.classify() falls back to for `id-ecPublicKey`,
    misclassifying it as family rsa with a false weak 256-bit key, 56 -> 81)
  - PUBLIC keys (v0.2.3): the portal RSA key exported as an OpenSSH-format
    .pub line (the same key material as the portal certificate — the graph
    links them through matching SPKI fingerprints), the API certificate's
    EC public key as a SubjectPublicKeyInfo PEM, and a standalone Ed25519
    deploy-key public half. Published public keys are part of every real
    estate (deploy keys, host keys, exported key material) and used to be
    invisible to the CBOM (roadmap rank 10).
  - JOSE artefacts: an RS256 JWT, an HS256 JWT, an EC JWK
  - source files with deliberate cryptographic references
  - assets_register.json: sensitivity / horizon / complexity per fixture —
    the "client-validated" context the risk engine consumes

Everything stays inside the lab directory: this is the isolated experimental
environment required by the research/commerce separation charter.
"""
import base64
import json
import os
import re
import shutil
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out", "fixtures")


def sh(args):
    p = subprocess.run(args, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError("%s failed: %s" % (" ".join(args), p.stderr.decode()[:200]))
    return p.stdout


def gen_certs():
    d = os.path.join(OUT, "certs")
    os.makedirs(d, exist_ok=True)
    # Lab root CA — RSA-3072, the root of trust the RSA leaves are signed with.
    # Its quantum-vulnerable key creates NEW exposure for every system whose
    # leaf certificate it signs (deprecation-impact chain via issued_by).
    sh(["openssl", "req", "-x509", "-newkey", "rsa:3072",
        "-keyout", d + "/ca_root_rsa3072.key", "-out", d + "/ca_root_rsa3072.pem",
        "-days", "3650", "-nodes", "-subj", "/CN=lab-root-ca.harch"])
    ca_cert, ca_key = d + "/ca_root_rsa3072.pem", d + "/ca_root_rsa3072.key"

    def sign(key_args, keyfile, csrfile, pemfile, subject):
        """Generate a leaf key (same algorithm/size as v0.1.0) + a CA-signed cert.

        The leaf key material, algorithm, key size and subject are identical to
        the v0.1.0 self-signed fixtures; only the issuer DN changes (the lab
        root CA), which the risk engine does not score.
        """
        sh(["openssl", "req", "-new"] + key_args +
           ["-keyout", keyfile, "-out", csrfile, "-nodes", "-subj", subject])
        sh(["openssl", "x509", "-req", "-in", csrfile,
            "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
            "-days", "3650", "-out", pemfile])

    # RSA-1024 — deliberately undersized (legacy payment host), CA-signed
    sign(["-newkey", "rsa:1024"], d + "/legacy_payment_rsa1024.key",
         d + "/legacy_payment_rsa1024.csr", d + "/legacy_payment_rsa1024.pem",
         "/CN=legacy-payment.lab.harch")
    # RSA-2048 — standard today, deprecated after 2030 (IR 8547), CA-signed
    sign(["-newkey", "rsa:2048"], d + "/portal_rsa2048.key",
         d + "/portal_rsa2048.csr", d + "/portal_rsa2048.pem",
         "/CN=portal.lab.harch")
    # ECDSA P-256 — stays SELF-SIGNED, byte-for-byte the v0.1.0 shape (see
    # module docstring: an RSA-CA signature would change its risk score)
    sh(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
        "-out", d + "/api_ecdsa_p256.key"])
    sh(["openssl", "req", "-x509", "-key", d + "/api_ecdsa_p256.key",
        "-out", d + "/api_ecdsa_p256.pem", "-days", "3650", "-nodes",
        "-subj", "/CN=api.lab.harch"])


def b64url(d):
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def gen_jose():
    d = os.path.join(OUT, "tokens")
    os.makedirs(d, exist_ok=True)
    # RS256 JWT (header only matters for inventory)
    hdr = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "lab-rsa-2048"}).encode())
    pl = b64url(json.dumps({"sub": "lab-user", "iss": "portal.lab.harch"}).encode())
    open(d + "/session_rs256.json", "w").write(
        json.dumps({"note": "fixture", "token": "%s.%s.labsignature" % (hdr, pl)}, indent=1))
    # HS256 JWT
    hdr2 = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    open(d + "/legacy_hs256.json", "w").write(
        json.dumps({"note": "fixture", "token": "%s.%s.labsig" % (hdr2, pl)}, indent=1))
    # EC JWK
    open(d + "/keys_jwk.json", "w").write(
        json.dumps({"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256",
                              "x": "lab", "y": "lab", "use": "sig"}]}, indent=1))


def gen_source():
    d = os.path.join(OUT, "src")
    os.makedirs(d, exist_ok=True)
    open(d + "/payments_service.py", "w").write(
        "# lab fixture — payment service\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "# protects cardholder data, confidentiality horizon 2036\n")
    open(d + "/legacy_gateway.js", "w").write(
        "// lab fixture — legacy gateway\n"
        "const crypto = require('crypto');\n"
        "const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n"
        "const old = crypto.createHash('sha1').update('x').digest('hex');\n")
    open(d + "/pqc_pilot.go", "w").write(
        "// lab fixture — post-quantum pilot\n"
        "// uses ML-KEM-768 (FIPS 203) for hybrid key establishment\n"
        "package pilot\n")


def _mpint(n):
    return (n or 0).to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _wire(name, *fields):
    def wstr(b):
        return len(b).to_bytes(4, "big") + b
    return wstr(name.encode()) + b"".join(wstr(f) for f in fields)


def _hexdump(text):
    """Concatenate the hex-dump lines of an openssl -text section."""
    return "".join(l.replace(":", "").replace(" ", "")
                   for l in text.splitlines()
                   if l.strip() and
                   all(c in "0123456789abcdefABCDEF:" for c in l.replace(" ", "")))


def gen_pubkeys():
    """Published public keys — the v0.2.3 asset kind (roadmap rank 10).

    No ssh-keygen dependency: the OpenSSH wire framing (RFC 4251 string /
    RFC 4253 ssh-rsa / RFC 8709 ssh-ed25519) is built here from the
    openssl-extracted components. The engine's wire PARSER is cross-checked
    against openssl's own SPKI conversion in the unit tests, so a framing
    mistake in these fixtures cannot go unnoticed (the key_match evidence
    would not match the certificate's SPKI and the graph would lose the
    edge).
    """
    d = os.path.join(OUT, "pubkeys")
    os.makedirs(d, exist_ok=True)
    # 1. the portal RSA key's public half, OpenSSH format — same keypair as
    #    certs/portal_rsa2048.pem/.key: the graph gains the cert -> pub ->
    #    private key chain on matching SPKI fingerprints
    text = sh(["openssl", "rsa", "-in",
               os.path.join(OUT, "certs", "portal_rsa2048.key"),
               "-noout", "-text"]).decode()
    # case-insensitive splits: openssl prints 'Modulus:' in SPKI text but
    # 'modulus:' in RSA private-key text (3.x), 'Exponent:' both ways
    n = int(_hexdump(re.split(r"[Mm]odulus:", text)[1]
                     .split("Exponent:")[0].split("exponent:")[0]), 16)
    exp_line = re.split(r"[Ee]xponent:", text)[1].splitlines()[0].strip()
    e = int(exp_line.split("(")[0], 10)
    blob = _wire("ssh-rsa", _mpint(e), _mpint(n))
    open(os.path.join(d, "portal_rsa2048.pub"), "w").write(
        "ssh-rsa %s lab-fixture\n" % base64.b64encode(blob).decode())
    # 2. the API certificate's public key, SubjectPublicKeyInfo PEM —
    #    matches certs/api_ecdsa_p256.pem (self-signed EC leaf)
    pub = sh(["openssl", "x509", "-pubkey", "-noout", "-in",
              os.path.join(OUT, "certs", "api_ecdsa_p256.pem")])
    open(os.path.join(d, "api_ecdsa_p256.pub.pem"), "wb").write(pub)
    # 3. a standalone Ed25519 deploy-key public half — classified, scored,
    #    but attached to no certificate (isolated node in the graph); the
    #    private half never touches the fixtures directory
    tmp = os.path.join(OUT, ".tmp_deploy_key")
    os.makedirs(tmp, exist_ok=True)
    priv = os.path.join(tmp, "deploy_ed25519.key")
    sh(["openssl", "genpkey", "-algorithm", "ed25519", "-out", priv])
    ed_text = sh(["openssl", "pkey", "-pubout", "-in", priv,
                  "-noout", "-text"]).decode()
    point = bytes.fromhex(_hexdump(ed_text.split("pub:")[1]))
    blob = _wire("ssh-ed25519", point)
    shutil.rmtree(tmp)  # the private half must not survive in the scanned scope
    open(os.path.join(d, "deploy_ed25519.pub"), "w").write(
        "ssh-ed25519 %s lab-fixture\n" % base64.b64encode(blob).decode())


def gen_register():
    reg = {
        os.path.join(OUT, "certs", "ca_root_rsa3072.pem"): dict(
            protects="lab root of trust", sensitivity=5, horizon=2036, complexity=3),
        os.path.join(OUT, "certs", "legacy_payment_rsa1024.pem"): dict(
            protects="legacy cardholder data flows", sensitivity=5, horizon=2036, complexity=3),
        os.path.join(OUT, "certs", "portal_rsa2048.pem"): dict(
            protects="customer portal sessions", sensitivity=3, horizon=2032, complexity=2),
        os.path.join(OUT, "certs", "api_ecdsa_p256.pem"): dict(
            protects="internal API authentication", sensitivity=2, horizon=2029, complexity=1),
        os.path.join(OUT, "pubkeys", "portal_rsa2048.pub"): dict(
            protects="customer portal sessions", sensitivity=3, horizon=2032, complexity=2),
        os.path.join(OUT, "pubkeys", "api_ecdsa_p256.pub.pem"): dict(
            protects="internal API authentication", sensitivity=2, horizon=2029, complexity=1),
        os.path.join(OUT, "pubkeys", "deploy_ed25519.pub"): dict(
            protects="deploy pipeline access", sensitivity=4, horizon=2033, complexity=2),
        os.path.join(OUT, "tokens", "session_rs256.json"): dict(
            protects="portal session tokens", sensitivity=3, horizon=2031, complexity=2),
        os.path.join(OUT, "tokens", "legacy_hs256.json"): dict(
            protects="legacy mobile sessions", sensitivity=2, horizon=2028, complexity=2),
        os.path.join(OUT, "src", "payments_service.py"): dict(
            protects="payment service key material", sensitivity=5, horizon=2036, complexity=2),
        os.path.join(OUT, "src", "legacy_gateway.js"): dict(
            protects="legacy gateway sessions", sensitivity=4, horizon=2033, complexity=3),
        os.path.join(OUT, "src", "pqc_pilot.go"): dict(
            protects="pqc pilot channel", sensitivity=5, horizon=2040, complexity=1),
    }
    with open(os.path.join(OUT, "assets_register.json"), "w") as f:
        json.dump(reg, f, indent=1)


def main():
    if os.path.isdir(OUT):
        import shutil
        shutil.rmtree(OUT)
    os.makedirs(OUT, exist_ok=True)
    gen_certs()
    gen_pubkeys()
    gen_jose()
    gen_source()
    gen_register()
    print("fixtures generated in", OUT)


if __name__ == "__main__":
    main()

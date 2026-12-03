#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab fixture generator for the Harch CryptoMap engine.

Generates, under lab/out/fixtures/ (gitignored — nothing generated is
committed):
  - certificates: RSA-1024 (undersized), RSA-2048, ECDSA P-256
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
    # RSA-1024 — deliberately undersized (legacy payment host)
    sh(["openssl", "req", "-x509", "-newkey", "rsa:1024", "-keyout", d + "/legacy_payment_rsa1024.key",
        "-out", d + "/legacy_payment_rsa1024.pem", "-days", "3650", "-nodes",
        "-subj", "/CN=legacy-payment.lab.harch"])
    # RSA-2048 — standard today, deprecated after 2030 (IR 8547)
    sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", d + "/portal_rsa2048.key",
        "-out", d + "/portal_rsa2048.pem", "-days", "3650", "-nodes",
        "-subj", "/CN=portal.lab.harch"])
    # ECDSA P-256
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


def gen_register():
    reg = {
        os.path.join(OUT, "certs", "legacy_payment_rsa1024.pem"): dict(
            protects="legacy cardholder data flows", sensitivity=5, horizon=2036, complexity=3),
        os.path.join(OUT, "certs", "portal_rsa2048.pem"): dict(
            protects="customer portal sessions", sensitivity=3, horizon=2032, complexity=2),
        os.path.join(OUT, "certs", "api_ecdsa_p256.pem"): dict(
            protects="internal API authentication", sensitivity=2, horizon=2029, complexity=1),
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
    gen_jose()
    gen_source()
    gen_register()
    print("fixtures generated in", OUT)


if __name__ == "__main__":
    main()

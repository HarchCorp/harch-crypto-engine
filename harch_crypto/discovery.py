#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harch CryptoMap engine — cryptographic asset discovery (v0.2).

Inventories WHERE an estate depends on cryptographic mechanisms. This is a
DEFENSIVE discovery tool: it records what is deployed, classifies published
properties of algorithms, and never attempts to break, stress or weaken any
mechanism (see the separation charter in README.md).

Collectors (all read-only, all against explicitly authorized scopes):
  - certfile : X.509 certificates, keys and PUBLIC keys on disk (openssl
               CLI, no deps; OpenSSH-format .pub lines parsed by spki.py)
  - tls      : live TLS endpoints (stdlib ssl)
  - ssh      : SSH host keys (ssh-keyscan, optional — skipped if absent);
               since v0.2.3 each key carries its SPKI SHA-256 fingerprint
               and exact key size derived from the wire format (spki.py),
               so a `serves` edge can originate from an SSH endpoint
  - jose     : JWT / JWK / JOSE artefacts in files
  - source   : cryptographic references in source code

Output: a normalized inventory (list of assets) + a CBOM-flavoured JSON.

Since v0.2 the collectors also record the EVIDENCE the dependency graph
(harch_crypto/dependency.py) is derived from: certificate assets carry their
issuer DN and SPKI SHA-256 fingerprint, key and TLS-endpoint assets their SPKI
fingerprint. These fields are additive — the risk engine ignores them.

Usage:
    harch-crypto scan --scope /authorized/dir --out inv.json --cbom cbom.json
    harch-crypto tls --host host.example.com --port 443 --out tls.json

Chantier 30 success criterion #1 (inventory engine on lab infrastructure).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone

from . import spki

ENGINE_NAME = "harch-crypto-engine"
ENGINE_VERSION = "0.2.3"

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _openssl(args, data=None):
    """Run an openssl subcommand; return stdout or None on failure."""
    try:
        p = subprocess.run(["openssl"] + args, input=data, capture_output=True, timeout=20)
        if p.returncode != 0:
            return None
        return p.stdout.decode("utf-8", "replace")
    except Exception:
        return None


def _openssl_bytes(args, data=None):
    """Run an openssl subcommand; return raw stdout bytes or None on failure.

    Binary-safe variant of _openssl, used for DER output (SPKI hashing).
    """
    try:
        p = subprocess.run(["openssl"] + args, input=data, capture_output=True, timeout=20)
        if p.returncode != 0:
            return None
        return p.stdout
    except Exception:
        return None


def spki_sha256_from_pem(pem):
    """SHA-256 hex fingerprint of the DER SubjectPublicKeyInfo of a PEM object.

    Accepts a PEM X.509 certificate (str or bytes). Uses the openssl CLI only
    (no third-party parsing): extract the public key, convert to DER, hash.
    Returns None when openssl cannot parse the input — the caller decides
    whether that means "no evidence" (never an invented fact).
    """
    if not pem:
        return None
    if isinstance(pem, bytes):
        pem = pem.decode("utf-8", "replace")
    pub_pem = _openssl(["x509", "-noout", "-pubkey"], pem.encode("utf-8"))
    if not pub_pem:
        return None
    return spki_sha256_from_pubkey_pem(pub_pem)


def spki_sha256_from_pubkey_pem(pub_pem):
    """SHA-256 hex fingerprint of a PEM SubjectPublicKeyInfo (public key)."""
    der = _openssl_bytes(["pkey", "-pubin", "-outform", "DER"],
                         pub_pem.encode("utf-8") if isinstance(pub_pem, str) else pub_pem)
    if not der:
        return None
    return hashlib.sha256(der).hexdigest()


def spki_sha256_from_private_pem(pem):
    """SHA-256 hex fingerprint of the SPKI of a PEM private key."""
    if not pem:
        return None
    der = _openssl_bytes(["pkey", "-pubout", "-outform", "DER"],
                         pem.encode("utf-8") if isinstance(pem, str) else pem)
    if not der:
        return None
    return hashlib.sha256(der).hexdigest()


def _pem_files(paths):
    for p in paths:
        if os.path.isfile(p) and p.lower().endswith((".pem", ".crt", ".cer", ".key", ".pub")):
            yield p
        elif os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for f in files:
                    if f.lower().endswith((".pem", ".crt", ".cer", ".key", ".pub")):
                        yield os.path.join(root, f)


def _files(paths, exts):
    for p in paths:
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for f in files:
                    if f.lower().endswith(exts):
                        yield os.path.join(root, f)


def _norm_pubkey(text):
    """Extract (algorithm, bits) from `openssl x509 -text` output."""
    m = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    algo = m.group(1) if m else "unknown"
    bits = None
    m = re.search(r"Public-Key:\s*\((\d+) bit\)", text)
    if m:
        bits = int(m.group(1))
    return algo, bits


def _norm_sig(text):
    m = re.search(r"Signature Algorithm:\s*(\S+)", text)
    return m.group(1) if m else "unknown"


def norm_dn(text):
    """Normalize an openssl DN line ('subject=...' / 'issuer=...') across
    openssl builds: strip the leading label, then canonicalize separator
    spacing. OpenSSL 3.0.x prints 'CN = x, O = y' (padded); 3.4+ prints the
    compact 'CN=x, O=y'; 1.1.x/LibreSSL 'compat' output is slash-separated
    ('/CN=x/O=y', escaped '/' in values as '\\/'). The same DN must compare
    equal in ALL builds — the lab selftest's CA check and the issued_by edge
    matching depend on it."""
    dn = (text or "").strip()
    dn = re.sub(r"^(subject|issuer)\s*=\s*", "", dn, count=1, flags=re.IGNORECASE)
    if dn.startswith("/"):
        # compat style: unescaped '/' separates the RDNs ('/CN=ca/O=org')
        dn = dn.lstrip("/")
        dn = re.sub(r"(?<!\\)/", ", ", dn)
    dn = re.sub(r"\s*=\s*", "=", dn)
    dn = re.sub(r"\s*,\s*", ", ", dn)
    return dn


def _not_after_epoch(text):
    m = re.search(r"Not After\s*:\s*(.+)", text)
    if not m:
        return None
    for fmt in ("%b %d %H:%M:%S %Y GMT", "%b  %d %H:%M:%S %Y GMT"):
        try:
            return datetime.strptime(m.group(1).strip(), fmt).replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------------------
# collector: certificates & keys on disk
# ---------------------------------------------------------------------------

def collect_certfiles(paths):
    assets = []
    for f in _pem_files(paths):
        try:
            raw = open(f, "rb").read()
        except Exception:
            continue
        # --- X.509 certificate?
        text = _openssl(["x509", "-noout", "-text"], raw)
        if text:
            algo, bits = _norm_pubkey(text)
            assets.append(dict(
                kind="certificate", location=f, algorithm=algo, key_size=bits,
                signature=_norm_sig(text), expires=_not_after_epoch(text),
                subject=norm_dn(_openssl(["x509", "-noout", "-subject"], raw)),
                issuer=norm_dn(_openssl(["x509", "-noout", "-issuer"], raw)),
                spki_sha256=spki_sha256_from_pem(raw),
                source="certfile"))
            continue
        # --- RSA private key? The 'Private-Key:' header is REQUIRED: the rsa
        # reader also accepts PUBLIC RSA PEMs (it prints 'Public-Key:' for
        # them) — a public key must not be recorded as a private key; it
        # falls through to the public-key branches below.
        text = _openssl(["rsa", "-noout", "-text"], raw)
        m = re.search(r"Private-Key:\s*\((\d+) bit", text or "")
        if text and m:
            assets.append(dict(
                kind="private-key", location=f, algorithm="rsa",
                key_size=int(m.group(1)),
                spki_sha256=spki_sha256_from_private_pem(raw),
                source="certfile"))
            continue
        # --- EC private key? 'openssl ec' accepts ANY key type since
        # openssl 3.x (it prints Ed25519/X25519/DSA keys too), so accept the
        # result as EC only with real EC evidence: a curve OID/NIST curve AND
        # the 'Private-Key:' header (a public EC PEM prints 'Public-Key:').
        # Anything else falls through — an Ed25519 key previously landed here
        # mislabelled as 'ec', and a public EC PEM still would.
        text = _openssl(["ec", "-noout", "-text"], raw)
        if text and "Private-Key:" in text and ("ASN1 OID:" in text or "NIST CURVE:" in text):
            m = re.search(r"Private-Key:\s*\((\d+) bit", text)
            curve = re.search(r"ASN1 OID:\s*(\S+)", text)
            assets.append(dict(
                kind="private-key", location=f, algorithm="ec",
                key_size=int(m.group(1)) if m else None,
                curve=curve.group(1) if curve else None,
                spki_sha256=spki_sha256_from_private_pem(raw),
                source="certfile"))
            continue
        # --- DSA private key? (quantum-vulnerable, min 2048 — see risk.KB)
        # Same 'Private-Key:' requirement as above.
        text = _openssl(["dsa", "-noout", "-text"], raw)
        m = re.search(r"Private-Key:\s*\((\d+) bit", text or "")
        if text and m:
            assets.append(dict(
                kind="private-key", location=f, algorithm="dsa",
                key_size=int(m.group(1)),
                spki_sha256=spki_sha256_from_private_pem(raw),
                source="certfile"))
            continue
        # --- other named private keys (Ed25519, X25519, ...): generic pkey
        #     parse; the typed header ('ED25519 Private-Key:') carries the
        #     algorithm, whatever key-size line it may or may not print.
        text = _openssl(["pkey", "-noout", "-text"], raw)
        m = re.match(r"\s*([A-Za-z0-9]+) Private-Key:", text or "")
        if text and m:
            assets.append(dict(
                kind="private-key", location=f,
                algorithm=m.group(1).lower(), key_size=None,
                spki_sha256=spki_sha256_from_private_pem(raw),
                source="certfile"))
            continue
        # --- PEM SubjectPublicKeyInfo (a published public key: SPKI PEM,
        #     PKCS#1 public PEM ... whatever openssl -pubin converts).
        #     AFTER every private probe: 'openssl pkey -pubin' also accepts
        #     PRIVATE key PEMs (verified — it emits their public half), so
        #     ordering here is what keeps the kinds honest. Properties come
        #     from spki.py's DER reader, not from per-build text scraping.
        pub_der = _openssl_bytes(["pkey", "-pubin", "-outform", "DER"], raw)
        props = spki.spki_properties_from_der(pub_der) if pub_der else None
        if props:
            assets.append(dict(
                kind="public-key", location=f,
                algorithm=props["algorithm"], key_size=props["key_size"],
                curve=props.get("curve"),
                spki_sha256=spki.spki_sha256_from_der(pub_der),
                source="certfile"))
            continue
        # --- OpenSSH one-line public key (id_*.pub, *_ed25519.pub,
        #     authorized_keys exports): "<type> <base64> [comment]" —
        #     parsed from the wire format by spki.py (no ssh-keygen needed).
        if raw and not raw.lstrip().startswith(b"-----"):
            props = spki.from_openssh_line(
                raw.decode("utf-8", "replace").strip().splitlines()[0])
            if props:
                assets.append(dict(
                    kind="public-key", location=f,
                    algorithm=props["algorithm"], key_size=props["key_size"],
                    curve=props.get("curve"),
                    spki_sha256=props["spki_sha256"],
                    source="certfile"))
    return assets


# ---------------------------------------------------------------------------
# collector: live TLS endpoint
# ---------------------------------------------------------------------------

def collect_tls(host, port, timeout=8):
    assets = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # inventory: we record what is deployed
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                suite = tls.cipher()
                version = tls.version()
        if not der:
            return assets
        pem = ssl.DER_cert_to_PEM_cert(der)
        text = _openssl(["x509", "-noout", "-text"], pem.encode())
        algo, bits = _norm_pubkey(text or "")
        assets.append(dict(
            kind="tls-endpoint", location="%s:%s" % (host, port), algorithm=algo,
            key_size=bits, signature=_norm_sig(text or ""), protocol=version,
            cipher=suite[0] if suite else None,
            expires=_not_after_epoch(text or ""),
            spki_sha256=spki_sha256_from_pem(pem), source="tls"))
    except Exception as e:
        assets.append(dict(kind="tls-endpoint", location="%s:%s" % (host, port),
                           algorithm=None, error=str(e)[:120], source="tls"))
    return assets


# ---------------------------------------------------------------------------
# collector: SSH host keys (optional — ssh-keyscan may be absent)
# ---------------------------------------------------------------------------

def collect_ssh(host, port=22):
    """SSH host keys via ssh-keyscan, with SPKI evidence from the wire format.

    Each recognized key (ssh-rsa, ssh-dss, ssh-ed25519, ecdsa-sha2-nistp*)
    carries its exact key size and its SPKI SHA-256 fingerprint derived by
    harch_crypto/spki.py from the RFC 4251 blob — real evidence, identical to
    what an X.509 cert would present for the same key material, so the
    dependency graph can link the endpoint to an inventory certificate
    (`serves` edge, previously TLS-only). Unknown/foreign key types
    (sk-*, *-cert-* ...) are still inventoried by name, without a fingerprint
    — absence of evidence, never a guess.
    """
    assets = []
    try:
        p = subprocess.run(["ssh-keyscan", "-T", "5", "-p", str(port), host],
                           capture_output=True, timeout=15)
        for line in (p.stdout or b"").decode("utf-8", "replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 3:
                continue
            ktype = parts[1]
            props = spki.from_openssh_line(" ".join(parts[1:]))
            assets.append(dict(kind="ssh-host-key",
                               location="%s:%s" % (host, port),
                               algorithm=ktype,
                               key_size=props["key_size"] if props else None,
                               spki_sha256=props["spki_sha256"] if props else None,
                               source="ssh"))
    except FileNotFoundError:
        assets.append(dict(kind="ssh-host-key", location="%s:%s" % (host, port),
                           algorithm=None, error="ssh-keyscan not available", source="ssh"))
    except Exception as e:
        assets.append(dict(kind="ssh-host-key", location="%s:%s" % (host, port),
                           algorithm=None, error=str(e)[:120], source="ssh"))
    return assets


# ---------------------------------------------------------------------------
# collector: JOSE artefacts (JWT, JWK) inside files
# ---------------------------------------------------------------------------

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
JWK_RE = re.compile(r"\{\s*\"kty\"\s*:\s*\"(\w+)\"[^}]*\"(?:crv|alg)\"\s*:\s*\"([^\"\s]+)\"")

def _b64url_json(seg):
    seg += "=" * (-len(seg) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(seg))
    except Exception:
        return None

def collect_jose(paths):
    assets = []
    for f in _files(paths, (".json", ".js", ".py", ".txt", ".yaml", ".yml", ".ts", ".conf")):
        try:
            content = open(f, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        for m in JWT_RE.finditer(content):
            hdr = _b64url_json(m.group(0).split(".")[0])
            if hdr:
                assets.append(dict(kind="jwt", location=f, algorithm=hdr.get("alg"),
                                   key_id=hdr.get("kid"), source="jose"))
        for m in JWK_RE.finditer(content):
            assets.append(dict(kind="jwk", location=f, algorithm=m.group(2),
                               key_type=m.group(1), source="jose"))
    return assets


# ---------------------------------------------------------------------------
# collector: cryptographic references in source code
# ---------------------------------------------------------------------------

SOURCE_PATTERNS = [
    ("rsa", "python", re.compile(r"RSA\.generate|generate_private_key\(rsa", re.I)),
    ("ec", "python", re.compile(r"generate_private_key\(ec\.|SECP256R1", re.I)),
    ("ed25519", "python", re.compile(r"Ed25519", re.I)),
    ("rsa", "javascript", re.compile(r"generateKeyPairSync\(\s*['\"]rsa|createSign\(['\"]RSA", re.I)),
    ("ec", "javascript", re.compile(r"generateKeyPairSync\(\s*['\"]ec|['\"]ecdsa", re.I)),
    ("ed25519", "javascript", re.compile(r"generateKeyPairSync\(\s*['\"]ed25519", re.I)),
    ("rsa", "java", re.compile(r"KeyPairGenerator\.getInstance\(\s*\"RSA", re.I)),
    ("ec", "java", re.compile(r"KeyPairGenerator\.getInstance\(\s*\"EC", re.I)),
    ("sha1", "any", re.compile(r"\bSHA-?1\b|createHash\(\s*['\"]sha1", re.I)),
    ("md5", "any", re.compile(r"\bMD5\b|createHash\(\s*['\"]md5", re.I)),
    ("sha2", "any", re.compile(r"\bSHA-?(?:256|384|512)\b|createHash\(\s*['\"]sha256", re.I)),
    ("3des", "any", re.compile(r"\b3DES\b|DES-EDE3", re.I)),
    ("aes", "any", re.compile(r"\bAES[-_]?(?:128|256)?\b|createCipheriv\(\s*['\"]aes", re.I)),
    ("ml-kem", "any", re.compile(r"ML-KEM|mlkem|Kyber", re.I)),
    ("ml-dsa", "any", re.compile(r"ML-DSA|mldsa|Dilithium", re.I)),
]

def collect_source(paths):
    assets = []
    for f in _files(paths, (".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs")):
        try:
            content = open(f, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        for algo, lang, rx in SOURCE_PATTERNS:
            n = len(rx.findall(content))
            if n:
                assets.append(dict(kind="source-reference", location=f, algorithm=algo,
                                   language=lang, occurrences=n, source="source"))
    return assets


# ---------------------------------------------------------------------------
# CBOM-flavoured export (Cryptographic Bill of Materials)
# ---------------------------------------------------------------------------

def to_cbom(assets, meta=None):
    return {
        "schema": "harch-cryptomap-cbom/0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generator": "%s %s (defensive discovery)" % (ENGINE_NAME, ENGINE_VERSION),
        "meta": meta or {},
        "assets": [
            {
                "algorithm": a.get("algorithm"),
                "keySize": a.get("key_size"),
                "kind": a.get("kind"),
                "location": a.get("location"),
                "protocol": a.get("protocol"),
                "signature": a.get("signature"),
                "expires": a.get("expires"),
            } for a in assets
        ],
    }


def _asset_sort_key(a):
    """Total-order key for one inventory asset (all string-typed)."""
    return (str(a.get("location", "")), str(a.get("kind", "")),
            str(a.get("algorithm", "")), str(a.get("key_size", "")),
            str(a.get("id", "")))


def canonical_order(assets):
    """Deterministic inventory order: (location, kind, algorithm, key_size, id).

    Collector outputs follow filesystem walk order, which varies across
    machines and runs — a reproducible export (and a diffable CLI inventory)
    needs an order that only depends on asset content. Two assets sharing
    every key field are interchangeable in output; their relative order keeps
    the input order (stable sort).
    """
    return sorted(assets, key=_asset_sort_key)


def scan(scope_paths, tls_targets=(), ssh_targets=()):
    """Run every file-based collector over the authorized scope paths."""
    assets = []
    assets += collect_certfiles(scope_paths)
    assets += collect_jose(scope_paths)
    assets += collect_source(scope_paths)
    for host, port in tls_targets:
        assets += collect_tls(host, port)
    for host, port in ssh_targets:
        assets += collect_ssh(host, port)
    return canonical_order(assets)

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harch CryptoMap engine — SubjectPublicKeyInfo plumbing (v0.2.3).

Two pure-stdlib jobs, both evidence-only (nothing invented, nothing
third-party):

1. SSH wire format → SPKI DER (RFC 4251 string/mpint framing; RFC 4253
   ssh-rsa/ssh-dss, RFC 5656 ecdsa-sha2-nistp*, RFC 8709 ssh-ed25519).
   ssh-keyscan output and OpenSSH ``.pub`` files carry keys as
   ``<name> <base64 blob>``; until now the engine could not derive an SPKI
   fingerprint from them, so a ``serves`` edge never originated from an SSH
   endpoint (the dependency module's own docstring mentions TLS/SSH —
   doc/impl mismatch, engine finding 5) and published public keys (deploy
   keys, host keys) were invisible to the CBOM — a false "no risk" for
   quantum-vulnerable public-key mechanisms (roadmap rank 10).

2. SPKI DER → published properties (algorithm OID, key size). The public-key
   collector converts a PEM SubjectPublicKeyInfo to DER with openssl (the
   engine's accepted dependency, same pattern as every other collector) and
   this module reads the structure — no fragile per-build text scraping.

Every parse failure returns None: absence of evidence, never an invented
fact. Malformed, truncated or inconsistent input can only yield None, never
a guessed fingerprint. Deterministic by construction (no clocks, no walk
order, no environment).

Cross-validation: the test suite derives the expected SPKI DER from openssl
itself (``openssl pkey -pubin -outform DER``) for the same key material and
requires byte-identical fingerprints — two independent implementations must
agree, so a wrong wire framing or a wrong DER construction cannot pass.
"""
import base64
import binascii
import hashlib
import re

# ---------------------------------------------------------------------------
# object identifiers (published, standard: RFC 4253/5656/8709, X.680 arcs)
# ---------------------------------------------------------------------------

OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"     # rsaEncryption
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"         # id-ecPublicKey
OID_DSA = "1.2.840.10040.4.1"                   # id-dsa (RFC 3279 §2.2.2)
OID_ED25519 = "1.3.101.112"                     # id-Ed25519
OID_X25519 = "1.3.101.110"                      # id-X25519
OID_X448 = "1.3.101.111"                        # id-X448
OID_ED448 = "1.3.101.113"                       # id-Ed448

# SPKI algorithm OID → the KB-facing algorithm name (risk.KB keys; the names
# `openssl x509 -text` prints, which the certfile collector already uses).
OID_ALGO = {
    OID_RSA_ENCRYPTION: "rsaEncryption",
    OID_EC_PUBLIC_KEY: "id-ecPublicKey",
    OID_DSA: "dsa",
    OID_ED25519: "ed25519",
    OID_X25519: "x25519",
    OID_X448: "x448",
    OID_ED448: "ed448",
}

# Named-curve OID → (KB-facing curve name, key size in bits). RFC 5656 §6.1
# curves only — anything else degrades to a point-length estimate, never a
# guess presented as a fact.
EC_CURVE_OIDS = {
    "1.2.840.10045.3.1.7": ("prime256v1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
    "1.3.132.0.10": ("secp256k1", 256),
}

# SSH wire key-type names this module understands (RFC 4253 §6.6, RFC 5656
# §3.1/6.2, RFC 8709 §4). Unknown names yield None — no fingerprint is ever
# guessed for a mechanism the module does not fully understand.
SSH_RSA = "ssh-rsa"
SSH_DSS = "ssh-dss"
SSH_ED25519 = "ssh-ed25519"
SSH_ECDSA_PREFIX = "ecdsa-sha2-"
SSH_ECDSA_CURVES = {"nistp256": ("prime256v1", 256),
                    "nistp384": ("secp384r1", 384),
                    "nistp521": ("secp521r1", 521)}

_MAX_WIRE_STRING = 1 << 20  # sane cap against absurd declared lengths


# ---------------------------------------------------------------------------
# DER primitives — encoder (SSH wire → SPKI) and reader (SPKI → properties)
# ---------------------------------------------------------------------------

def _der_len(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der(tag, payload):
    return bytes([tag]) + _der_len(len(payload)) + payload


def _der_sequence(*parts):
    return _der(0x30, b"".join(parts))


def _der_oid(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    if len(arcs) < 2 or arcs[0] > 2 or (arcs[0] < 2 and arcs[1] > 39):
        raise ValueError("invalid OID %r" % dotted)
    body = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        chunk = bytearray([arc & 0x7F])
        arc >>= 7
        while arc:
            chunk.append(arc & 0x7F)
            arc >>= 7
        chunk.reverse()
        for i in range(len(chunk) - 1):
            chunk[i] |= 0x80
        body.extend(chunk)
    return _der(0x06, bytes(body))


def _der_integer(uint_be):
    """Unsigned big-endian bytes → DER INTEGER (signed two's complement)."""
    s = uint_be.lstrip(b"\x00")
    if not s:
        return _der(0x02, b"\x00")
    if s[0] & 0x80:
        s = b"\x00" + s
    return _der(0x02, s)


def _der_bitstring(data):
    return _der(0x03, b"\x00" + data)  # zero unused bits


def _uint_bits(uint_be):
    """Bit length of an unsigned big-endian integer payload."""
    v = uint_be.lstrip(b"\x00")
    if not v:
        return 0
    return (len(v) - 1) * 8 + v[0].bit_length()


def _read_tlv(buf, off):
    """One DER TLV → (tag, value, next_offset) or None on malformation."""
    if off + 2 > len(buf):
        return None
    tag = buf[off]
    if tag & 0x1F == 0x1F:
        return None  # multi-byte tags never occur in SPKI structures
    ln = buf[off + 1]
    off += 2
    if ln & 0x80:
        nb = ln & 0x7F
        if nb == 0 or off + nb > len(buf):
            return None
        ln = int.from_bytes(buf[off:off + nb], "big")
        off += nb
    if off + ln > len(buf):
        return None
    return tag, buf[off:off + ln], off + ln


def _expect(buf, off, tag):
    tlv = _read_tlv(buf, off)
    if tlv is None or tlv[0] != tag:
        return None
    return tlv


# ---------------------------------------------------------------------------
# SPKI DER → published properties
# ---------------------------------------------------------------------------

def _read_oid(buf, off):
    tlv = _expect(buf, off, 0x06)
    if tlv is None:
        return None
    tag, val, nxt = tlv
    arcs = [val[0] // 40, val[0] % 40]
    cur = 0
    for b in val[1:]:
        cur = (cur << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(cur)
            cur = 0
    if cur:
        return None  # truncated final arc
    return ".".join(str(a) for a in arcs), nxt


def spki_properties_from_der(der):
    """Published properties of a DER SubjectPublicKeyInfo.

    Returns dict(algorithm, key_size, curve=None) or None when the structure
    is not a supported SPKI (absence of evidence). Key sizes: modulus bits
    (RSA), p bits (DSA), named-curve bits (EC), fixed sizes for the RFC 8709
    / X25519/X448/Ed448 families.
    """
    if not isinstance(der, (bytes, bytearray)) or not der:
        return None
    tlv = _expect(bytes(der), 0, 0x30)
    if tlv is None:
        return None
    _tag, spki_body, _ = tlv
    # SubjectPublicKeyInfo ::= SEQ { AlgorithmIdentifier, BIT STRING }
    head = _read_tlv(spki_body, 0)
    if head is None or head[0] != 0x30:
        return None
    _tag, algid_body, nxt = head
    # AlgorithmIdentifier ::= SEQ { algorithm OID, parameters OPTIONAL }
    oid = _read_oid(algid_body, 0)
    if oid is None:
        return None
    algo_oid, after_oid = oid
    param = algid_body[after_oid:] if after_oid < len(algid_body) else b""
    bit = _read_tlv(spki_body, nxt)
    if bit is None or bit[0] != 0x03:
        return None
    _bt, bitval, _ = bit
    if not bitval or bitval[0] != 0:
        return None  # non-zero unused bits — unsupported
    point = bitval[1:]

    if algo_oid == OID_RSA_ENCRYPTION:
        inner = _expect(point, 0, 0x30)
        if inner is None:
            return None
        _t, seq_body, _ = inner
        n_tlv = _read_tlv(seq_body, 0)
        if n_tlv is None or n_tlv[0] != 0x02:
            return None
        return dict(algorithm=OID_ALGO[algo_oid],
                    key_size=_uint_bits(n_tlv[1]), curve=None)
    if algo_oid == OID_DSA:
        # RFC 3279: Dss-Params ::= SEQ { p, q, g } inside AlgorithmIdentifier
        params_seq = _expect(param, 0, 0x30)
        if params_seq is None:
            return None
        p_tlv = _read_tlv(params_seq[1], 0)
        if p_tlv is None or p_tlv[0] != 0x02:
            return None
        return dict(algorithm=OID_ALGO[algo_oid],
                    key_size=_uint_bits(p_tlv[1]), curve=None)
    if algo_oid == OID_EC_PUBLIC_KEY:
        param_tlv = _read_tlv(param, 0)
        curve = None
        size = None
        if param_tlv is not None and param_tlv[0] == 0x06:
            named = _read_oid(param, 0)
            if named:
                info = EC_CURVE_OIDS.get(named[0])
                if info:
                    curve, size = info
        if size is None and point:
            # unnamed (explicit-parameter) EC key: point-length estimate for
            # an uncompressed 0x04 point only — never claimed for a
            # compressed/hybrid point we cannot verify
            if point[0] == 0x04 and (len(point) - 1) % 2 == 0:
                size = ((len(point) - 1) // 2) * 8
                curve = None
        if size is None:
            return None  # cannot state a size honestly → no properties
        return dict(algorithm=OID_ALGO[algo_oid], key_size=size, curve=curve)
    fixed = {OID_ED25519: 256, OID_X25519: 256, OID_X448: 448, OID_ED448: 456}
    if algo_oid in fixed:
        return dict(algorithm=OID_ALGO[algo_oid], key_size=fixed[algo_oid],
                    curve=None)
    return None  # unsupported algorithm — no invented properties


def spki_sha256_from_der(der):
    """SHA-256 hex fingerprint of a DER SPKI, or None on empty input."""
    if not der:
        return None
    return hashlib.sha256(bytes(der)).hexdigest()


# ---------------------------------------------------------------------------
# SSH wire format → SPKI DER
# ---------------------------------------------------------------------------

def _read_wire_string(blob, off):
    if off + 4 > len(blob):
        return None
    n = int.from_bytes(blob[off:off + 4], "big")
    if n > _MAX_WIRE_STRING or off + 4 + n > len(blob):
        return None
    return blob[off + 4:off + 4 + n], off + 4 + n


def _spki_der_rsa(modulus, exponent):
    # RFC 8017: rsaEncryption AlgorithmIdentifier carries NULL parameters
    return _der_sequence(
        _der_sequence(_der_oid(OID_RSA_ENCRYPTION), _der(0x05, b"")),
        _der_bitstring(_der_sequence(_der_integer(modulus),
                                     _der_integer(exponent))))


def _spki_der_dss(p, q, g, y):
    return _der_sequence(
        _der_sequence(_der_oid(OID_DSA),
                      _der_sequence(_der_integer(p), _der_integer(q),
                                    _der_integer(g))),
        _der_bitstring(_der_integer(y)))


def _spki_der_ec(curve_oid, point):
    return _der_sequence(
        _der_sequence(_der_oid(OID_EC_PUBLIC_KEY), _der_oid(curve_oid)),
        _der_bitstring(point))


def _spki_der_oid_only(algo_oid, point):
    """Ed25519/X25519/X448/Ed448: AlgorithmIdentifier without parameters."""
    return _der_sequence(_der_sequence(_der_oid(algo_oid)),
                         _der_bitstring(point))


def from_ssh_wire(blob):
    """Parse an SSH wire-format public key blob (RFC 4251 framing).

    Returns dict(algorithm=<wire name>, key_size, spki_sha256, curve=None)
    or None on any malformation / unsupported name. The SPKI DER is built
    here (stdlib) and fingerprinted; the test suite cross-checks every
    supported type against openssl's own conversion of the same key.
    """
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < 8:
        return None
    blob = bytes(blob)
    name_s = _read_wire_string(blob, 0)
    if name_s is None:
        return None
    name_raw, off = name_s
    try:
        name = name_raw.decode("ascii")
    except UnicodeDecodeError:
        return None

    if name == SSH_RSA:
        e_s = _read_wire_string(blob, off)
        n_s = _read_wire_string(blob, e_s[1]) if e_s else None
        if not (e_s and n_s):
            return None
        der = _spki_der_rsa(n_s[0], e_s[0])
        return dict(algorithm=name, key_size=_uint_bits(n_s[0]), curve=None,
                    spki_sha256=spki_sha256_from_der(der))
    if name == SSH_DSS:
        fields = []
        cur = off
        for _ in range(4):  # p, q, g, y
            s = _read_wire_string(blob, cur)
            if s is None:
                return None
            fields.append(s[0])
            cur = s[1]
        p, q, g, y = fields
        der = _spki_der_dss(p, q, g, y)
        return dict(algorithm=name, key_size=_uint_bits(p), curve=None,
                    spki_sha256=spki_sha256_from_der(der))
    if name == SSH_ED25519:
        pt_s = _read_wire_string(blob, off)
        if pt_s is None or len(pt_s[0]) != 32:
            return None
        der = _spki_der_oid_only(OID_ED25519, pt_s[0])
        return dict(algorithm=name, key_size=256, curve=None,
                    spki_sha256=spki_sha256_from_der(der))
    if name.startswith(SSH_ECDSA_PREFIX):
        curve_name = name[len(SSH_ECDSA_PREFIX):]
        if curve_name not in SSH_ECDSA_CURVES:
            return None
        cname_s = _read_wire_string(blob, off)
        q_s = _read_wire_string(blob, cname_s[1]) if cname_s else None
        if not (cname_s and q_s):
            return None
        expected = curve_name.encode("ascii")
        if cname_s[0] != expected:
            return None  # inconsistent curve field — no evidence
        curve_oid = {
            "nistp256": "1.2.840.10045.3.1.7",
            "nistp384": "1.3.132.0.34",
            "nistp521": "1.3.132.0.35",
        }[curve_name]
        curve_name_kb, size = SSH_ECDSA_CURVES[curve_name]
        der = _spki_der_ec(curve_oid, q_s[0])
        return dict(algorithm=name, key_size=size, curve=curve_name_kb,
                    spki_sha256=spki_sha256_from_der(der))
    return None  # unknown mechanism — never a guessed fingerprint


# ---------------------------------------------------------------------------
# OpenSSH one-line public keys ("ssh-ed25519 AAAA… comment")
# ---------------------------------------------------------------------------

_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def from_openssh_line(line):
    """Parse one OpenSSH public-key line ("<type> <base64> [comment>").

    The type field must match the type inside the blob (an inconsistent
    line carries no evidence). Returns the same shape as from_ssh_wire().
    """
    if not line:
        return None
    parts = str(line).strip().split()
    if len(parts) < 2:
        return None
    if not _B64_RE.match(parts[1]):
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        return None
    props = from_ssh_wire(blob)
    if props is None:
        return None
    if props["algorithm"] != parts[0]:
        return None
    return props

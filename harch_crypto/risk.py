#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harch CryptoMap engine — risk prioritization (v0.1).

Turns a CryptoMap inventory into an ordered, justified migration queue.
DEFENSIVE ONLY: it classifies published properties of algorithms; it never
attempts to break, stress or weaken anything.

Determinism: the score is a pure function of (asset, context) — same input,
same output, weights fixed below. Reproducible by design (criterion #3). The
queue is totally ordered too: equal scores break by (location, id) so the
output never depends on filesystem scan order (see _tiebreak).

Sources for the knowledge base (publications, not claims):
  - NIST IR 8547 (final, 2026-10-27): quantum-vulnerable public-key algorithms
    deprecated after 2030 at ANY key size; disallowed after 2035. SHA-1
    disallowed after 2030 in FIPS-validated modules. US federal key-establish-
    ment deadline 2030-12-31, signatures 2031-12-31 for HVA / high-impact.
  - FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA): the PQC
    standards an estate migrates TO.
"""
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# knowledge base — published properties only
# ---------------------------------------------------------------------------

KB = {
    # algorithm (lowercase, as normalized by the engine): properties
    "rsaEncryption":        dict(family="rsa",     qv=True,  min_ok=2048, nist="deprecated_2030"),
    "rsa":                  dict(family="rsa",     qv=True,  min_ok=2048, nist="deprecated_2030"),
    "id-ecPublicKey":       dict(family="ec",      qv=True,  min_ok=256,  nist="deprecated_2030"),
    "ec":                   dict(family="ec",      qv=True,  min_ok=256,  nist="deprecated_2030"),
    "ecdsa-with-sha256":    dict(family="ec",      qv=True,  min_ok=256,  nist="deprecated_2030"),
    "ed25519":              dict(family="ed25519", qv=True,  min_ok=256,  nist="deprecated_2030"),
    "ssh-ed25519":          dict(family="ed25519", qv=True,  min_ok=256,  nist="deprecated_2030"),
    "ssh-rsa":              dict(family="rsa",     qv=True,  min_ok=2048, nist="deprecated_2030"),
    "dh":                   dict(family="dh",      qv=True,  min_ok=2048, nist="deprecated_2030"),
    "rs256":                dict(family="rsa",     qv=True,  min_ok=2048, nist="deprecated_2030"),
    "es256":                dict(family="ec",      qv=True,  min_ok=256,  nist="deprecated_2030"),
    "hs256":                dict(family="hmac",    qv=False, min_ok=256,  nist="ok"),
    "sha1":                 dict(family="sha1",    qv=False, min_ok=0,    nist="disallowed_2030"),
    "sha256withrsaencryption": dict(family="rsa",  qv=True,  min_ok=2048, nist="deprecated_2030"),
    "sha1withrsaencryption":   dict(family="rsa",  qv=True,  min_ok=2048, nist="deprecated_2030"),
    "md5withrsaencryption":    dict(family="rsa",  qv=True,  min_ok=2048, nist="deprecated_2030"),
    "md5":                     dict(family="md5",    qv=False, min_ok=0,    nist="broken"),
    "dsa":                     dict(family="dsa",    qv=True,  min_ok=2048, nist="deprecated_2030"),
    "ssh-dss":                 dict(family="dsa",    qv=True,  min_ok=2048, nist="deprecated_2030"),
    "x25519":                  dict(family="x25519", qv=True,  min_ok=256,  nist="deprecated_2030"),
    "x448":                    dict(family="x448",   qv=True,  min_ok=448,  nist="deprecated_2030"),
    "ed448":                   dict(family="ed25519", qv=True, min_ok=448,  nist="deprecated_2030"),
    # Curve names (JOSE "crv", SEC2/OID names) — a JWK with crv but no alg is
    # captured with the curve name as its algorithm (discovery, JOSE
    # collector). Without these entries it fell to "unknown" and scored 0 —
    # yet every one of these curves is a quantum-vulnerable public-key
    # mechanism (chantier 49, engine finding 4). Same shape as "ec".
    "p-256":                   dict(family="ec",     qv=True,  min_ok=256,  nist="deprecated_2030"),
    "p-384":                   dict(family="ec",     qv=True,  min_ok=256,  nist="deprecated_2030"),
    "p-521":                   dict(family="ec",     qv=True,  min_ok=256,  nist="deprecated_2030"),
    "secp256r1":               dict(family="ec",     qv=True,  min_ok=256,  nist="deprecated_2030"),
    "prime256v1":              dict(family="ec",     qv=True,  min_ok=256,  nist="deprecated_2030"),
    "secp256k1":               dict(family="ec",     qv=True,  min_ok=256,  nist="deprecated_2030"),
    "secp384r1":               dict(family="ec",     qv=True,  min_ok=256,  nist="deprecated_2030"),
    "secp521r1":               dict(family="ec",     qv=True,  min_ok=256,  nist="deprecated_2030"),
    "sha2":                 dict(family="sha2",    qv=False, min_ok=0,    nist="ok"),
    "sha-256":              dict(family="sha2",    qv=False, min_ok=0,    nist="ok"),
    "aes":                  dict(family="aes",     qv=False, min_ok=128,  nist="ok"),
    "3des":                 dict(family="3des",    qv=False, min_ok=0,    nist="broken"),
    "ml-kem":               dict(family="ml-kem",  qv=False, min_ok=0,    nist="pqc_standard"),
    "ml-dsa":               dict(family="ml-dsa",  qv=False, min_ok=0,    nist="pqc_standard"),
    "slh-dsa":              dict(family="slh-dsa", qv=False, min_ok=0,    nist="pqc_standard"),
}

NIST_DATES = {
    "ok": 2035,             # no forced migration; revisit at disallowed horizon
    "deprecated_2030": 2030,  # deprecated after 2030 (IR 8547)
    "disallowed_2030": 2030,  # e.g. SHA-1 in validated modules
    "disallowed_2035": 2035,
    "broken": 2026,           # already broken classically — act now
    "pqc_standard": None,     # migration TARGET, no deadline
}

# ---------------------------------------------------------------------------
# scoring weights — fixed, documented, reproducible
# ---------------------------------------------------------------------------
W_QUANTUM = 40      # base weight for a quantum-vulnerable public-key mechanism
W_WEAK_KEY = 25     # key below the algorithm's accepted strength
W_BROKEN = 40       # already-broken classical mechanism (3DES...)
W_SHA1 = 30         # SHA-1 anywhere in a signature path
W_SENSITIVITY = 6   # per data-sensitivity tier (1-5)
W_HNDL = 15         # data whose confidentiality must outlive 2030 (HNDL)
W_HNDL_2035 = 5     # additional weight when horizon >= 2035
W_COMPLEXITY = 4    # per replacement-complexity tier (1-3) — start earlier
W_PQC = 0           # already post-quantum: no migration pressure


_KB_LOWER = {k.lower(): v for k, v in KB.items()}


def classify(asset):
    """Map an inventory asset onto the knowledge base. Returns (entry, algo_key)."""
    algo = (asset.get("algorithm") or "").lower()
    sig = (asset.get("signature") or "").lower()
    for key in (algo, sig, algo.replace(" ", "")):
        if key in KB:
            return KB[key], key
        if key in _KB_LOWER:
            return _KB_LOWER[key], key
    # families by prefix
    # (alignement coordonné 2026-12-05, roadmap rank 4 : les noms PQC
    #  paramétrés doivent rejoindre leur famille — ml-kem-768 → ml-kem,
    #  ml-dsa-65 → ml-dsa, slh-dsa-sha2-256s → slh-dsa — au lieu de
    #  tomber sur « unknown » parce que la clé de préfixe « ml- »
    #  n'existe pas dans la KB ; identique dans harch-cryptomap risk.ts.)
    for prefix in ("rsa", "ec", "ed25519", "dilithium", "ml-", "slh-dsa", "sha1", "sha-1"):
        if algo.startswith(prefix):
            fam = {"dilithium": "ml-dsa", "sha-1": "sha1"}.get(prefix, prefix)
            if prefix == "ml-":
                fam = "-".join(algo.split("-")[:2])
            return KB.get(fam, dict(family=algo, qv=False, min_ok=0, nist="unknown")), fam
    return None, algo


def score(asset, ctx):
    """Score one asset. ctx: {sensitivity 1-5, horizon year, complexity 1-3}.

    Returns dict(score, deadline, reasons[]) — pure function, no side effects.
    """
    entry, algo_key = classify(asset)
    reasons = []
    if entry is None:
        return dict(score=0, deadline=None, reasons=["unknown algorithm — manual review"])
    if entry["nist"] == "pqc_standard":
        return dict(score=W_PQC, deadline=None,
                    reasons=["post-quantum standard (FIPS 203/204/205) — no migration needed"])

    s = 0
    deadline = NIST_DATES.get(entry["nist"])

    if entry["qv"]:
        s += W_QUANTUM
        reasons.append("quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2035 (NIST IR 8547)")
    if entry["nist"] == "broken":
        s += W_BROKEN
        reasons.append("classically broken mechanism — replace immediately")
    # SHA-1 anywhere in a signature path — not just the sha1 family: an
    # X.509 certificate SIGNED with sha1WithRSAEncryption carries SHA-1 in
    # its signature path even though classify() maps it to the rsa family
    # (the public-key family drives the quantum weight, the signature hash
    # this one).
    sig_path = ("%s %s" % (asset.get("algorithm") or "",
                           asset.get("signature") or "")).lower()
    if entry["family"] == "sha1" or entry["nist"] == "disallowed_2030" \
            or "sha-1" in sig_path or "sha1" in sig_path:
        s += W_SHA1
        reasons.append("SHA-1 in the signature path — disallowed after 2030 (NIST IR 8547)")
    # MD5 in a signature path: chosen-prefix collisions have been practical
    # since 2008 (rogue-CA demonstration) — classically broken, not merely
    # deprecated. ("md5" family entries already carry W_BROKEN above.)
    if "md5" in sig_path and entry["family"] != "md5":
        s += W_BROKEN
        reasons.append("MD5 in the signature path — classically broken, replace immediately")
    bits = asset.get("key_size") or 0
    if entry["min_ok"] and bits and bits < entry["min_ok"]:
        s += W_WEAK_KEY
        reasons.append("key size %d below the accepted minimum (%d) for %s" % (bits, entry["min_ok"], entry["family"]))

    sens = min(5, max(1, int(ctx.get("sensitivity", 3))))
    s += W_SENSITIVITY * sens
    horizon = int(ctx.get("horizon", 2030))
    if horizon >= 2030:
        s += W_HNDL
        reasons.append("protected data must stay confidential past %d — harvest-now-decrypt-later exposure" % horizon)
        if horizon >= 2035:
            s += W_HNDL_2035
    if deadline and horizon > deadline:
        # data outlives the algorithm's allowed lifetime
        s += W_HNDL_2035
        reasons.append("confidentiality horizon (%d) exceeds the mechanism's disallowance date" % horizon)
    comp = min(3, max(1, int(ctx.get("complexity", 2))))
    s += W_COMPLEXITY * comp
    reasons.append("replacement complexity tier %d/3 — longer work starts earlier" % comp)

    return dict(score=s, deadline=deadline, reasons=reasons)


def _tiebreak(item):
    """Canonical total order for equal scores.

    Python's sort is stable, so equal scores keep the *input* order — and the
    input order comes from filesystem discovery, which varies across machines
    and runs. A reproducible queue (the engine's criterion #3) needs a total
    order that does not depend on it: score desc, then asset location asc,
    then asset id asc.
    """
    a = item["asset"]
    return (-item["score"], str(a.get("location", "")), str(a.get("id", "")))


def prioritize(assets, register):
    """register: {location or asset-id -> ctx}. Returns ordered queue."""
    out = []
    for i, a in enumerate(assets):
        ctx = register.get(a.get("location"), register.get(a.get("id"), {}))
        r = score(a, ctx)
        out.append(dict(rank=0, asset=a, ctx=ctx, **r))
    out.sort(key=_tiebreak)
    for i, item in enumerate(out, 1):
        item["rank"] = i
    return out


def summarize(queue):
    """Exposure summary for the report."""
    total = len(queue)
    qv = sum(1 for x in queue if any("quantum-vulnerable" in r for r in x["reasons"]))
    weak = sum(1 for x in queue if any("below the accepted minimum" in r for r in x["reasons"]))
    pqc = sum(1 for x in queue if any("post-quantum standard" in r for r in x["reasons"]))
    return dict(total=total, quantum_vulnerable=qv, weak_keys=weak, already_pqc=pqc,
                generated_at=datetime.now(timezone.utc).isoformat())

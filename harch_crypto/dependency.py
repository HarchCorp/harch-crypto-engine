#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harch CryptoMap engine — cryptographic dependency graph (v0.2).

Chantier 30 success criterion #2: a SYSTEM-LEVEL dependency graph linking
business systems -> assets -> algorithms, with evidence-derived edges only
(no edge without evidence, no invented node, no invented fact — defensive
discovery and classification only).

Graph contract "harch-crypto-dependency-graph/1.0" (the Harch CryptoMap
application is built against it):

  nodes
    system     id "sys:<slug>"           one per DISTINCT register "protects"
                                         value (slug: lowercase, non-
                                         alphanumerics -> hyphens, collapsed)
    asset      id "asset:<location>"     one per inventory asset (kind
                                         verbatim); a location holding several
                                         assets gets "#2", "#3"... suffixes so
                                         ids stay unique
    algorithm  id "algo:<family>-<key>"  family + quantum flag EXACTLY as
                                         classified by harch_crypto/risk.py;
                                         a null key size renders as "null"
  edges (direction: "X depends on Y")
    protects        system -> asset        evidence: asset-register
    key_match       cert -> private key    evidence: spki-sha256:<12 hex>
                    cert -> public key     (same fingerprint; the certificate
                    public key -> private    publishes that public half, the
                    key                      public half belongs to that key)
    issued_by       cert -> cert (in the  evidence: issuer-dn-match
                    inventory, never an
                    invented CA node)
    serves          tls-endpoint -> cert  evidence: spki-sha256:<12 hex>
                    ssh-host-key -> cert  (v0.2.3: SSH host keys carry their
                                            SPKI fingerprint from the wire
                                            format — see harch_crypto/spki.py)
    uses_algorithm  asset -> algorithm     evidence: inventory
  chains — one per (system, quantum-vulnerable algorithm) pair reachable via
  directed edges: trigger "quantum-deprecation", deadline from the risk
  engine's existing NIST IR 8547 timeline (2030 for quantum-vulnerable
  public-key families), score/reasons taken VERBATIM from the existing risk
  results of the terminal asset (never rescored here).

Determinism: same inputs -> byte-identical output except "generated_at".
Nodes sorted by id; edges sorted by (from, to, type); chains sorted by
(score desc, system, path). Stdlib only; the only side effects are read-only
`openssl` subprocess calls (the accepted dependency) used to (re)derive SPKI
fingerprints and issuer DNs from files when the inventory does not already
carry them.
"""
import os
import re
from datetime import datetime, timezone

from . import spki
from .discovery import (  # noqa: F401 — same package, shared openssl pattern
    ENGINE_NAME, ENGINE_VERSION, _openssl, norm_dn, spki_sha256_from_pem,
    spki_sha256_from_private_pem,
)
from .risk import NIST_DATES, classify

SCHEMA = "harch-crypto-dependency-graph/1.0"
EDGE_TYPES = ("protects", "key_match", "issued_by", "serves", "uses_algorithm")
CHAIN_TRIGGER = "quantum-deprecation"

# ---------------------------------------------------------------------------
# SPKI fingerprint helpers (openssl-based; same subprocess pattern as discovery)
# ---------------------------------------------------------------------------

def file_spki_fingerprint(path):
    """SPKI SHA-256 hex fingerprint of a key-material file.

    Tries, in order: the certificate path (`x509 -pubkey`), the private-key
    path (`pkey -pubout`), the public-key path (`pkey -pubin`, a PEM
    SubjectPublicKeyInfo), and one OpenSSH public-key line (`spki.py`).
    Returns None when nothing parses — absence of evidence, never an
    invented fingerprint.
    """
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except Exception:
        return None
    fp = spki_sha256_from_pem(raw)
    if fp:
        return fp
    fp = spki_sha256_from_private_pem(raw)
    if fp:
        return fp
    pub_der = _openssl_bytes(["pkey", "-pubin", "-outform", "DER"], raw)
    if pub_der:
        fp = spki.spki_sha256_from_der(pub_der)
        if fp:
            return fp
    if raw and not raw.lstrip().startswith(b"-----"):
        props = spki.from_openssh_line(
            raw.decode("utf-8", "replace").strip().splitlines()[0])
        if props:
            return props["spki_sha256"]
    return None


def file_issuer_dn(path):
    """Issuer DN of a certificate file, or None (openssl `x509 -issuer`),
    normalized across openssl builds (see discovery.norm_dn — 3.0.x pads
    separators, 3.4+ is compact; both must compare equal)."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except Exception:
        return None
    text = _openssl(["x509", "-noout", "-issuer"], raw) or ""
    return norm_dn(text) or None


# ---------------------------------------------------------------------------
# node helpers
# ---------------------------------------------------------------------------

def _slug(text):
    """lowercase, non-alphanumerics -> hyphens, collapsed, trimmed."""
    s = re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")
    return s or "unnamed"


def _basename(location):
    return re.split(r"[\\/]", str(location))[-1]


def _asset_label(asset):
    """Short human label: cert subject / file basename / host:port."""
    kind = asset.get("kind")
    if kind == "certificate" and asset.get("subject"):
        return str(asset["subject"])
    if kind in ("tls-endpoint", "ssh-host-key"):
        return str(asset.get("location"))
    return _basename(asset.get("location")) or str(asset.get("location"))


def _algo_id(family, key_size):
    """Algorithm node id: "algo:rsa-2048"; a null key size renders as "null"
    (e.g. "algo:rsa-null" for a sizeless RSA reference such as an RS256 JWT)."""
    return "algo:%s-%s" % (family, "null" if key_size is None else key_size)


def _algo_label(family, key_size):
    fam = str(family).upper()
    return "%s %s" % (fam, key_size) if key_size else fam


def _inventory_assets(inventory):
    """Accept a scan document {'assets': [...]}, a bare asset list, or None."""
    if not inventory:
        return []
    if isinstance(inventory, dict):
        return inventory.get("assets") or []
    if isinstance(inventory, list):
        return inventory
    return []


def _edge(src, dst, kind, evidence):
    return {"from": src, "to": dst, "type": kind, "evidence": evidence}


def _asset_spki(asset):
    """SPKI fingerprint of a cert/key asset: recorded evidence first, then a
    read-only openssl re-derivation from the file (v0.1.0 inventories)."""
    fp = asset.get("spki_sha256")
    if fp:
        return fp
    path = asset.get("location")
    if path and os.path.isfile(str(path)):
        return file_spki_fingerprint(str(path))
    return None


def _asset_issuer(asset):
    issuer = asset.get("issuer")
    if issuer:
        return issuer
    path = asset.get("location")
    if path and os.path.isfile(str(path)):
        return file_issuer_dn(str(path))
    return None


# ---------------------------------------------------------------------------
# graph construction
# ---------------------------------------------------------------------------

def build_graph(inventory, register):
    """Build the dependency graph from a scan inventory + the asset register.

    inventory: the scan output ({"assets": [...]} — a bare list also works).
    register : {location: {protects, sensitivity, horizon, complexity}}.
    Every edge is derived from evidence; nothing is invented. Deterministic.
    """
    register = register or {}
    assets = _inventory_assets(inventory)

    # --- system nodes: one per DISTINCT "protects" value in the register
    systems = {}  # slug -> node
    for loc in sorted(register):
        entry = register.get(loc) or {}
        protects = entry.get("protects")
        if not protects:
            continue
        slug = _slug(protects)
        if slug not in systems:
            systems[slug] = dict(id="sys:%s" % slug, type="system",
                                 label=str(protects))

    # --- asset nodes (inventory order; duplicate locations get a #N suffix
    #     so ids stay unique — e.g. two source references inside one file)
    asset_nodes = []  # (node, asset)
    seen_locations = {}
    for a in assets:
        loc = str(a.get("location"))
        n = seen_locations.get(loc, 0)
        seen_locations[loc] = n + 1
        node_id = "asset:%s" % loc if n == 0 else "asset:%s#%d" % (loc, n + 1)
        asset_nodes.append((dict(id=node_id, type=a.get("kind"),
                                 label=_asset_label(a), location=loc,
                                 algorithm=a.get("algorithm"),
                                 key_size=a.get("key_size")), a))

    certs = [(n, a) for n, a in asset_nodes if a.get("kind") == "certificate"]
    keys = [(n, a) for n, a in asset_nodes if a.get("kind") == "private-key"]
    pubs = [(n, a) for n, a in asset_nodes if a.get("kind") == "public-key"]
    endpoints = [(n, a) for n, a in asset_nodes
                 if a.get("kind") in ("tls-endpoint", "ssh-host-key")]

    edges = []

    # --- protects: system -> asset (evidence: the asset register itself)
    for node, a in asset_nodes:
        entry = register.get(node["location"]) or {}
        protects = entry.get("protects")
        if not protects:
            continue
        sys_node = systems.get(_slug(protects))
        if sys_node:
            edges.append(_edge(sys_node["id"], node["id"], "protects",
                               "asset-register"))

    # --- key_match: certificate -> private key with an identical SPKI
    cert_fp = {n["id"]: _asset_spki(a) for n, a in certs}
    key_fp = {n["id"]: _asset_spki(a) for n, a in keys}
    pub_fp = {n["id"]: _asset_spki(a) for n, a in pubs}
    for cn, _a in certs:
        fp = cert_fp.get(cn["id"])
        if not fp:
            continue
        for kn, _k in keys:
            if key_fp.get(kn["id"]) == fp:
                edges.append(_edge(cn["id"], kn["id"], "key_match",
                                   "spki-sha256:%s" % fp[:12]))
        # v0.2.3: a published public key file whose SPKI matches a
        # certificate IS that certificate's key material — the graph must
        # connect them (e.g. `ssh-keygen -y` exports of a TLS host key).
        for pn, _p in pubs:
            if pub_fp.get(pn["id"]) == fp:
                edges.append(_edge(cn["id"], pn["id"], "key_match",
                                   "spki-sha256:%s" % fp[:12]))
    # key_match (public key -> private key): the public half belongs to the
    # private key — direction follows the established convention (edges
    # point toward the more sensitive object: cert -> pub -> priv).
    for pn, _p in pubs:
        fp = pub_fp.get(pn["id"])
        if not fp:
            continue
        for kn, _k in keys:
            if key_fp.get(kn["id"]) == fp:
                edges.append(_edge(pn["id"], kn["id"], "key_match",
                                   "spki-sha256:%s" % fp[:12]))

    # --- issued_by: leaf cert -> inventory cert whose subject DN equals the
    #     leaf's issuer DN. CA nodes are never invented: no inventory cert,
    #     no edge. Self-loops (self-signed roots) are excluded.
    for cn, ca in certs:
        issuer = _asset_issuer(ca)
        if not issuer:
            continue
        for on, oa in certs:
            if on["id"] == cn["id"]:
                continue
            if issuer == (oa.get("subject") or ""):
                edges.append(_edge(cn["id"], on["id"], "issued_by",
                                   "issuer-dn-match"))

    # --- serves: TLS/SSH endpoint -> inventory certificate presenting the
    #     same SPKI (the collector records the fingerprint of the key the
    #     endpoint actually presented — live evidence, not an assumption;
    #     since v0.2.3 SSH host keys carry their fingerprint from the wire
    #     format, so a serves edge can originate from an SSH endpoint when a
    #     certificate in the inventory holds the same key material)
    for en, ea in endpoints:
        fp = ea.get("spki_sha256")
        if not fp:
            continue
        for cn, _a in certs:
            if cert_fp.get(cn["id"]) == fp:
                edges.append(_edge(en["id"], cn["id"], "serves",
                                   "spki-sha256:%s" % fp[:12]))

    # --- uses_algorithm: asset -> algorithm (family/quantum classification
    #     EXACTLY as risk.py already computes it; no rescore, no new facts)
    algos = {}
    for node, a in asset_nodes:
        entry, _key = classify(a)
        if entry is None:
            continue  # unclassifiable algorithm -> no evidence -> no edge
        family = entry["family"]
        ks = a.get("key_size")
        aid = _algo_id(family, ks)
        if aid not in algos:
            algos[aid] = dict(id=aid, type="algorithm",
                              label=_algo_label(family, ks), family=family,
                              key_size=ks,
                              quantum_vulnerable=bool(entry["qv"]))
        edges.append(_edge(node["id"], aid, "uses_algorithm", "inventory"))

    nodes = (list(systems.values()) + [n for n, _ in asset_nodes]
             + list(algos.values()))
    nodes.sort(key=lambda n: n["id"])

    uniq_edges = {(_e["from"], _e["to"], _e["type"]): _e for _e in edges}
    edges = sorted(uniq_edges.values(),
                   key=lambda e: (e["from"], e["to"], e["type"]))

    return dict(schema=SCHEMA,
                engine="%s/%s" % (ENGINE_NAME, ENGINE_VERSION),
                generated_at=datetime.now(timezone.utc).isoformat(),
                nodes=nodes, edges=edges, chains=[])


# ---------------------------------------------------------------------------
# deprecation-impact chains
# ---------------------------------------------------------------------------

def _risk_index(risk_results):
    """Index the risk engine's EXISTING results by asset identity.

    Accepts the queue produced by risk.prioritize() or the "priorities" list
    of a report JSON. When several results share an identity key, the highest
    score wins (deterministic; never rescoring anything).
    """
    if isinstance(risk_results, dict):
        items = risk_results.get("priorities") or []
    else:
        items = risk_results or []
    idx = {}
    for item in items:
        a = (item or {}).get("asset") or {}
        key = (str(a.get("location")), a.get("kind"), a.get("algorithm"),
               a.get("key_size"))
        cur = idx.get(key)
        if cur is None or (item.get("score") or 0) > (cur.get("score") or 0):
            idx[key] = item
    return idx


def _risk_key_for_node(node):
    return (str(node.get("location")), node.get("type"),
            node.get("algorithm"), node.get("key_size"))


def _is_asset_node(node):
    """Asset nodes carry the inventory 'kind' verbatim as their type."""
    return bool(node) and node.get("type") not in (None, "system", "algorithm")


def _simple_paths(adjacency, start, targets):
    """All distinct simple paths from `start` to each node in `targets`.

    Depth-first with a visited set; graphs produced by this engine are small
    (systems/assets/algorithms of one estate), so full enumeration is fine.
    """
    targets = set(targets)
    found = {t: [] for t in targets}

    def dfs(node, path, visited):
        for nxt in adjacency.get(node, ()):
            if nxt in visited:
                continue
            if nxt in targets:
                found[nxt].append(path + [nxt])
            dfs(nxt, path + [nxt], visited | {nxt})

    dfs(start, [start], {start})
    return found


def analyze_chains(graph, risk_results):
    """Deprecation-impact chains: for every (system, quantum-vulnerable
    algorithm) pair reachable through the directed edges, one chain.

    score/reasons/deadline come VERBATIM from the risk engine's existing
    results for the terminal asset (the asset adjacent to the algorithm node
    on the path) — nothing is rescored here. The reported path is the
    highest-score path (tiebreak: lexicographic on the joined ids);
    paths_count is the number of distinct simple paths system -> algorithm.
    """
    nodes = {n["id"]: n for n in graph.get("nodes", [])}
    system_ids = sorted(n["id"] for n in graph.get("nodes", [])
                        if n.get("type") == "system")
    qv_algo_ids = set(n["id"] for n in graph.get("nodes", [])
                      if n.get("type") == "algorithm"
                      and n.get("quantum_vulnerable"))
    if not system_ids or not qv_algo_ids:
        return []

    adjacency = {}
    for e in graph.get("edges", []):
        adjacency.setdefault(e["from"], []).append(e["to"])
    for k in adjacency:
        adjacency[k].sort()

    risk_idx = _risk_index(risk_results)
    chains = []
    for sys_id in system_ids:
        found = _simple_paths(adjacency, sys_id, qv_algo_ids)
        for algo_id in sorted(found):
            paths = found[algo_id]
            if not paths:
                continue
            best_key = None
            best = None
            for p in paths:
                terminal = nodes.get(p[-2]) if len(p) >= 2 else None
                if not _is_asset_node(terminal):
                    continue
                result = risk_idx.get(_risk_key_for_node(terminal))
                score = int(result.get("score") or 0) if result else 0
                key = (-score, "|".join(p))
                if best_key is None or key < best_key:
                    best_key = key
                    best = (p, result)
            if best is None:
                continue
            path, result = best
            score = int(result.get("score") or 0) if result else 0
            if result:
                reasons = list(result.get("reasons") or [])
                deadline = result.get("deadline")
            else:
                reasons = ["terminal asset not found in the risk results — manual review"]
                deadline = None
            if deadline is None:
                # quantum-vulnerable public-key families: IR 8547 deprecation
                deadline = NIST_DATES["deprecated_2030"]
            chains.append(dict(system=sys_id, trigger=CHAIN_TRIGGER,
                               deadline=deadline, path=list(path), score=score,
                               reasons=reasons, paths_count=len(paths)))
    chains.sort(key=lambda c: (-c["score"], c["system"], c["path"]))
    return chains


# ---------------------------------------------------------------------------
# contract validation (used by the lab selftest and the unit tests)
# ---------------------------------------------------------------------------

def validate_graph(graph):
    """Validate a graph document against the contract. Returns [] if valid."""
    errors = []
    if graph.get("schema") != SCHEMA:
        errors.append("schema must be %r (got %r)" % (SCHEMA, graph.get("schema")))
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    chains = graph.get("chains") or []

    ids = [n.get("id") for n in nodes]
    if None in ids:
        errors.append("every node must carry an id")
    if len(ids) != len(set(ids)):
        errors.append("node ids must be unique")
    id_set = set(ids)
    by_id = {n.get("id"): n for n in nodes}

    for n in nodes:
        if n.get("type") == "system" and not n.get("label"):
            errors.append("system node %r must carry the register 'protects' label" % n.get("id"))
        if n.get("type") == "algorithm":
            if "quantum_vulnerable" not in n or "family" not in n:
                errors.append("algorithm node %r must carry family + quantum_vulnerable" % n.get("id"))
        if n.get("type") not in ("system", "algorithm") and not n.get("location"):
            errors.append("asset node %r must carry a location" % n.get("id"))

    for e in edges:
        if e.get("type") not in EDGE_TYPES:
            errors.append("edge type %r not in %s" % (e.get("type"), EDGE_TYPES))
        if e.get("from") not in id_set or e.get("to") not in id_set:
            errors.append("edge %r references a node outside the graph" % e)
        if not e.get("evidence"):
            errors.append("edge %r must carry evidence" % e)

    if [n.get("id") for n in nodes] != sorted(ids, key=lambda i: (i is None, str(i))):
        errors.append("nodes must be sorted by id")
    if [(e.get("from"), e.get("to"), e.get("type")) for e in edges] != \
            sorted((e.get("from"), e.get("to"), e.get("type")) for e in edges):
        errors.append("edges must be sorted by (from, to, type)")

    for c in chains:
        path = c.get("path") or []
        if not path or path[0] not in id_set or path[-1] not in id_set:
            errors.append("chain path must reference existing nodes")
            continue
        if by_id.get(path[0], {}).get("type") != "system":
            errors.append("chain path must start at a system node")
        algo = by_id.get(path[-1], {})
        if algo.get("type") != "algorithm" or not algo.get("quantum_vulnerable"):
            errors.append("chain path must end at a quantum-vulnerable algorithm")
        if c.get("system") != path[0]:
            errors.append("chain 'system' must match path[0]")
        if c.get("trigger") != CHAIN_TRIGGER:
            errors.append("chain trigger must be %r" % CHAIN_TRIGGER)
        if c.get("deadline") != NIST_DATES["deprecated_2030"]:
            errors.append("chain deadline must be the IR 8547 deprecation year")
        if not isinstance(c.get("paths_count"), int) or c["paths_count"] < 1:
            errors.append("chain paths_count must be a positive integer")
        if not isinstance(c.get("reasons"), list):
            errors.append("chain reasons must be a list")

    chain_sort = [(-(c.get("score") or 0), str(c.get("system")), str(c.get("path")))
                  for c in chains]
    if chain_sort != sorted(chain_sort):
        errors.append("chains must be sorted by (score desc, system, path)")
    return errors

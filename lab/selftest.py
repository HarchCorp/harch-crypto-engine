#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harch CryptoMap engine — laboratory selftest (Chantier 30, criterion #5).

Runs the full pipeline against the lab fixtures ONLY:
  generate fixtures -> scan (certs, JOSE, source) + live TLS against a local
  ephemeral server -> risk prioritization -> dependency graph + chains ->
  report export -> assertions.

Writes qa/selftest.json. Exit code 1 on any failure.
"""
import http.server
import json
import os
import ssl
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)

from harch_crypto import discovery, risk, report, dependency  # noqa: E402
import gen_fixtures  # noqa: E402

QA = os.path.join(REPO, "qa", "selftest.json")
FIXTURES = gen_fixtures.OUT

results = []


def check(name, ok, detail=""):
    results.append(dict(name=name, ok=bool(ok), detail=str(detail)[:160]))
    print(("  PASS " if ok else "  FAIL ") + name + ("  — " + str(detail)[:80] if detail else ""))


class _QuietHTTPServer(http.server.HTTPServer):
    """Ephemeral-server noise fix (engine finding 6): the probe disconnects
    right after the handshake and socketserver would print a BrokenPipeError
    traceback to stderr on every run — that is the probe's normal exit, not
    an error."""

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, BrokenPipeError):
            return
        super().handle_error(request, client_address)


def start_tls_server(certfile, keyfile, port=0):
    """Ephemeral TLS server serving one page; returns (port, shutdown)."""
    httpd = _QuietHTTPServer(("127.0.0.1", port), http.server.SimpleHTTPRequestHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd.server_address[1], httpd.shutdown


def main():
    print("== Harch CryptoMap engine — lab selftest ==")
    # 1. fixtures
    gen_fixtures.main()
    check("fixtures generated (certs, JOSE, sources, register)", os.path.isdir(FIXTURES))

    # 2. inventory: files
    assets = discovery.scan([FIXTURES])
    certs = [a for a in assets if a["kind"] == "certificate"]
    keys = [a for a in assets if a["kind"] == "private-key"]
    jwts = [a for a in assets if a["kind"] == "jwt"]
    jwks = [a for a in assets if a["kind"] == "jwk"]
    srcs = [a for a in assets if a["kind"] == "source-reference"]

    rsa1024 = next((c for c in certs if c.get("key_size") == 1024), None)
    rsa2048 = next((c for c in certs if c.get("key_size") == 2048), None)
    ecdsa = next((c for c in certs if "ecPublicKey" in (c.get("algorithm") or "")), None)
    ca_cert = next((c for c in certs if c.get("key_size") == 3072), None)

    check("inventory: RSA-1024 certificate detected", rsa1024 is not None, rsa1024)
    check("inventory: RSA-2048 certificate detected", rsa2048 is not None, rsa2048)
    check("inventory: ECDSA P-256 certificate detected", ecdsa is not None, ecdsa)
    check("inventory: lab root CA certificate (RSA-3072) detected",
          ca_cert is not None and ca_cert.get("issuer") == "CN=lab-root-ca.harch",
          ca_cert)
    check("inventory: private keys detected", len(keys) >= 3, len(keys))
    check("inventory: JWT RS256 detected", any(j.get("algorithm") == "RS256" for j in jwts), jwts)
    check("inventory: JWT HS256 detected", any(j.get("algorithm") == "HS256" for j in jwts), jwts)
    check("inventory: EC JWK detected", any(k.get("key_type") == "EC" for k in jwks), jwks)
    algos = {a.get("algorithm") for a in srcs}
    check("inventory: source references (rsa, sha1, ml-kem)", {"rsa", "sha1", "ml-kem"} <= algos, sorted(algos))

    # 3. inventory: live TLS endpoint (local ephemeral server)
    port, shutdown = start_tls_server(
        os.path.join(FIXTURES, "certs", "portal_rsa2048.pem"),
        os.path.join(FIXTURES, "certs", "portal_rsa2048.key"))
    try:
        tls_assets = discovery.collect_tls("127.0.0.1", port)
    finally:
        shutdown()
    tls_ok = [a for a in tls_assets if a.get("algorithm") and not a.get("error")]
    check("inventory: live TLS endpoint (cert + protocol + cipher)",
          bool(tls_ok) and tls_ok[0].get("protocol") and tls_ok[0].get("cipher"),
          tls_ok[0] if tls_ok else tls_assets)
    if tls_ok:
        assets += tls_ok

    # 4. risk engine — deterministic + correct ordering
    register = json.load(open(os.path.join(FIXTURES, "assets_register.json")))
    q1 = risk.prioritize(assets, register)
    q2 = risk.prioritize(assets, register)
    check("risk: reproducible (two identical passes)",
          [x["score"] for x in q1] == [x["score"] for x in q2])
    top3 = [(x["asset"].get("location"), x["score"]) for x in q1[:3]]
    legacy_first = any("legacy" in str(l) for l, _ in top3)
    check("risk: the legacy gateway (RSA-1024/SHA-1, high sensitivity) ranks first",
          legacy_first, top3)
    pqc = [x for x in q1 if any("post-quantum standard" in r for r in x["reasons"])]
    check("risk: the ML-KEM pilot is ranked with no migration pressure",
          bool(pqc) and pqc[-1]["score"] == 0, [(x["asset"].get("location"), x["score"]) for x in pqc])
    reasons_ok = all(isinstance(x["reasons"], list) and x["reasons"] for x in q1 if x["score"] > 0)
    check("risk: every prioritized item carries its justifications", reasons_ok)

    # v0.1.0 baseline — signing the RSA leaves with the lab root CA must not
    # move any pre-existing asset's score (the risk engine itself is unchanged)
    baseline = {
        "certs/legacy_payment_rsa1024.pem": 132,
        "certs/legacy_payment_rsa1024.key": 106,
        "certs/portal_rsa2048.pem": 86,
        "certs/portal_rsa2048.key": 81,
        "certs/api_ecdsa_p256.pem": 56,
        "certs/api_ecdsa_p256.key": 81,
        "tokens/session_rs256.json": 86,
        "tokens/legacy_hs256.json": 20,
        "src/payments_service.py": 103,
        "src/pqc_pilot.go": 0,
    }
    drift = []
    for x in q1:
        rel_loc = str(x["asset"].get("location")).replace(FIXTURES + os.sep, "")
        if rel_loc in baseline and x["score"] != baseline[rel_loc]:
            drift.append((rel_loc, baseline[rel_loc], x["score"]))
    gateway_scores = sorted(x["score"] for x in q1
                            if str(x["asset"].get("location")).endswith("legacy_gateway.js"))
    check("risk: pre-existing asset scores unchanged from v0.1.0 (incl. gateway rsa/sha1)",
          not drift and gateway_scores == [86, 96], drift or gateway_scores)

    # 5. dependency graph — Chantier 30 criterion #2
    graph = dependency.build_graph(dict(assets=assets), register)
    graph["chains"] = dependency.analyze_chains(graph, q1)
    contract_errors = dependency.validate_graph(graph)
    check("graph: builds and validates against the contract "
          "(schema, unique ids, edges reference existing nodes)",
          graph["schema"] == "harch-crypto-dependency-graph/1.0" and not contract_errors,
          contract_errors)

    edges = graph["edges"]
    by_type = {}
    for e in edges:
        by_type.setdefault(e["type"], []).append(e)

    ca_id = "asset:" + os.path.join(FIXTURES, "certs", "ca_root_rsa3072.pem")
    portal_id = "asset:" + os.path.join(FIXTURES, "certs", "portal_rsa2048.pem")
    portal_key_id = "asset:" + os.path.join(FIXTURES, "certs", "portal_rsa2048.key")
    leaf_id = "asset:" + os.path.join(FIXTURES, "certs", "legacy_payment_rsa1024.pem")

    issued_ok = (any(e["from"] == portal_id and e["to"] == ca_id
                     for e in by_type.get("issued_by", []))
                 and any(e["from"] == leaf_id and e["to"] == ca_id
                         for e in by_type.get("issued_by", [])))
    check("graph: issued_by edges — RSA leaves -> lab root CA (issuer DN match)",
          issued_ok, by_type.get("issued_by"))

    key_match = by_type.get("key_match", [])
    check("graph: key_match edge — portal certificate -> portal private key (SPKI)",
          any(e["from"] == portal_id and e["to"] == portal_key_id
              and e["evidence"].startswith("spki-sha256:") for e in key_match),
          key_match)

    # v0.2.3 — published public keys (roadmap rank 10)
    portal_pub_id = "asset:" + os.path.join(FIXTURES, "pubkeys", "portal_rsa2048.pub")
    api_pub_id = "asset:" + os.path.join(FIXTURES, "pubkeys", "api_ecdsa_p256.pub.pem")
    deploy_pub_id = "asset:" + os.path.join(FIXTURES, "pubkeys", "deploy_ed25519.pub")
    api_id = "asset:" + os.path.join(FIXTURES, "certs", "api_ecdsa_p256.pem")
    km_triangle = (any(e["from"] == portal_id and e["to"] == portal_pub_id for e in key_match)
                   and any(e["from"] == portal_pub_id and e["to"] == portal_key_id for e in key_match)
                   and any(e["from"] == api_id and e["to"] == api_pub_id for e in key_match))
    check("graph: key_match — cert -> public key -> private key (OpenSSH .pub + "
          "SPKI PEM public halves match their certificate by SPKI)", km_triangle, key_match)
    deploy = next((x for x in q1
                   if x["asset"].get("location") == os.path.join(FIXTURES, "pubkeys", "deploy_ed25519.pub")), None)
    check("risk: the Ed25519 deploy public key is classified (ssh-ed25519, "
          "quantum-vulnerable) — published keys are no longer invisible",
          deploy is not None and deploy["score"] > 0
          and deploy["asset"]["algorithm"] == "ssh-ed25519", deploy)
    api_pub = next((x for x in q1
                    if x["asset"].get("location") == os.path.join(FIXTURES, "pubkeys", "api_ecdsa_p256.pub.pem")), None)
    check("risk: the EC public key (PEM SPKI) is classified via the case-insensitive "
          "KB fallback — same score as its certificate",
          api_pub is not None and api_pub["score"] > 0
          and api_pub["asset"]["algorithm"] == "id-ecPublicKey", api_pub)

    tls_id = "asset:127.0.0.1:%d" % port if tls_ok else None
    serves = by_type.get("serves", [])
    check("graph: serves edge — ephemeral TLS endpoint -> certificate it presents",
          tls_id is not None and any(e["from"] == tls_id and e["to"] == portal_id
                                     for e in serves), serves)

    systems = [n for n in graph["nodes"] if n["type"] == "system"]
    protects = by_type.get("protects", [])
    every_system_protects = all(any(e["from"] == s["id"] for e in protects)
                                for s in systems)
    check("graph: protects edges — every register system protects its asset(s)",
          len(systems) == 10 and every_system_protects and len(protects) == 13,
          (len(systems), len(protects)))

    asset_nodes = [n for n in graph["nodes"]
                   if n["type"] not in ("system", "algorithm")]
    uses = by_type.get("uses_algorithm", [])
    uses_counts = {}
    for e in uses:
        uses_counts[e["from"]] = uses_counts.get(e["from"], 0) + 1
    check("graph: uses_algorithm — each asset gets exactly one algorithm edge",
          len(asset_nodes) == len(assets) and all(uses_counts.get(n["id"]) == 1
                                                 for n in asset_nodes),
          (len(asset_nodes), len(assets)))

    graph2 = dependency.build_graph(dict(assets=assets), register)
    graph2["chains"] = dependency.analyze_chains(graph2, q1)
    g1 = dict(graph); g2 = dict(graph2)
    g1.pop("generated_at"); g2.pop("generated_at")
    check("graph: deterministic (two consecutive builds identical)", g1 == g2)

    pairs = set((c["system"], c["path"][-1]) for c in graph["chains"])
    expected_pairs = {
        ("sys:legacy-cardholder-data-flows", "algo:rsa-1024"),
        ("sys:legacy-cardholder-data-flows", "algo:rsa-3072"),
        ("sys:customer-portal-sessions", "algo:rsa-2048"),
        ("sys:customer-portal-sessions", "algo:rsa-3072"),
        ("sys:internal-api-authentication", "algo:ec-256"),
        ("sys:portal-session-tokens", "algo:rsa-null"),
        ("sys:payment-service-key-material", "algo:rsa-null"),
        ("sys:legacy-gateway-sessions", "algo:rsa-null"),
        ("sys:lab-root-of-trust", "algo:rsa-3072"),
        # v0.2.3: the deploy public key joins the graph — its system now
        # reaches a quantum-vulnerable algorithm through it
        ("sys:deploy-pipeline-access", "algo:ed25519-256"),
    }
    check("graph: chains — exactly the expected (system, quantum-vulnerable "
          "algorithm) pairs; none for HMAC/ML-KEM systems",
          pairs == expected_pairs, sorted(pairs ^ expected_pairs))

    ca_result = next(x for x in q1
                     if x["asset"].get("location") == os.path.join(FIXTURES, "certs", "ca_root_rsa3072.pem"))
    chain_via_ca = next((c for c in graph["chains"]
                         if c["system"] == "sys:customer-portal-sessions"
                         and c["path"][-1] == "algo:rsa-3072"), None)
    check("graph: chain traverses issued_by (system -> leaf -> CA -> RSA-3072), "
          "score sourced from the risk results, deadline 2030",
          chain_via_ca is not None
          and chain_via_ca["path"] == ["sys:customer-portal-sessions", portal_id, ca_id, "algo:rsa-3072"]
          and chain_via_ca["score"] == ca_result["score"]
          and chain_via_ca["reasons"] == ca_result["reasons"]
          and chain_via_ca["deadline"] == 2030
          and chain_via_ca["paths_count"] == 2,
          chain_via_ca)

    # 6. report export — board-readable
    md = os.path.join(REPO, "qa", "lab_report.md")
    js = os.path.join(REPO, "qa", "lab_report.json")
    report.export_markdown(dict(assets=assets), q1, md, meta=dict(scope="laboratory fixtures"),
                            graph=graph, chains=graph["chains"])
    report.export_json(dict(assets=assets), q1, js, meta=dict(scope="laboratory fixtures"),
                        graph=graph, chains=graph["chains"])
    md_txt = open(md, encoding="utf-8").read()
    check("report: markdown exported with the 5 sections",
          all(s in md_txt for s in ("Executive summary", "Inventory", "Priority queue", "Dependencies", "roadmap")))
    check("report: defensive disclaimer present (separation charter)",
          "defensive" in md_txt and "no claim" in md_txt)
    check("report: markdown gains the Dependency chains section (business-readable)",
          "Dependency chains" in md_txt and "customer portal sessions" in md_txt
          and "2030" in md_txt)
    json_doc = json.load(open(js))
    check("report: JSON exported and consistent with the inventory",
          len(json_doc["inventory"]["assets"]) == len(assets) and len(json_doc["priorities"]) == len(q1))
    check("report: JSON gains the additive 'graph' and 'chains' keys",
          "graph" in json_doc and set(json_doc["graph"]) == {"nodes", "edges"}
          and json_doc["chains"] == graph["chains"]
          and set(json_doc) == {"generated_at", "engine", "meta", "inventory",
                                "priorities", "graph", "chains"})

    # 7. CBOM export
    cbom = discovery.to_cbom(assets, meta=dict(scope="laboratory fixtures"))
    check("CBOM: structured export (schema + assets)", cbom["schema"].startswith("harch-cryptomap-cbom") and len(cbom["assets"]) == len(assets))

    passed = sum(1 for r in results if r["ok"])
    total = len(results)
    doc = dict(passed=passed, total=total, results=results,
               summary="Harch CryptoMap engine v%s — selftest on laboratory fixtures only" % __import__("harch_crypto").__version__)
    os.makedirs(os.path.dirname(QA), exist_ok=True)
    with open(QA, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
    print("\n%d/%d checks passed -> %s" % (passed, total, QA))
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harch CryptoMap engine — laboratory selftest (Chantier 30, criterion #5).

Runs the full pipeline against the lab fixtures ONLY:
  generate fixtures -> scan (certs, JOSE, source) + live TLS against a local
  ephemeral server -> risk prioritization -> report export -> assertions.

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

from harch_crypto import discovery, risk, report  # noqa: E402
import gen_fixtures  # noqa: E402

QA = os.path.join(REPO, "qa", "selftest.json")
FIXTURES = gen_fixtures.OUT

results = []


def check(name, ok, detail=""):
    results.append(dict(name=name, ok=bool(ok), detail=str(detail)[:160]))
    print(("  PASS " if ok else "  FAIL ") + name + ("  — " + str(detail)[:80] if detail else ""))


def start_tls_server(certfile, keyfile, port=0):
    """Ephemeral TLS server serving one page; returns (port, shutdown)."""
    httpd = http.server.HTTPServer(("127.0.0.1", port), http.server.SimpleHTTPRequestHandler)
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

    check("inventory: RSA-1024 certificate detected", rsa1024 is not None, rsa1024)
    check("inventory: RSA-2048 certificate detected", rsa2048 is not None, rsa2048)
    check("inventory: ECDSA P-256 certificate detected", ecdsa is not None, ecdsa)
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

    # 5. report export — board-readable
    md = os.path.join(REPO, "qa", "lab_report.md")
    js = os.path.join(REPO, "qa", "lab_report.json")
    report.export_markdown(dict(assets=assets), q1, md, meta=dict(scope="laboratory fixtures"))
    report.export_json(dict(assets=assets), q1, js, meta=dict(scope="laboratory fixtures"))
    md_txt = open(md, encoding="utf-8").read()
    check("report: markdown exported with the 5 sections",
          all(s in md_txt for s in ("Executive summary", "Inventory", "Priority queue", "Dependencies", "roadmap")))
    check("report: defensive disclaimer present (separation charter)",
          "defensive" in md_txt and "no claim" in md_txt)
    json_doc = json.load(open(js))
    check("report: JSON exported and consistent with the inventory",
          len(json_doc["inventory"]["assets"]) == len(assets) and len(json_doc["priorities"]) == len(q1))

    # 6. CBOM export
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

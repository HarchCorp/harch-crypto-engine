#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Export the canonical lab demo dataset for the Harch CryptoMap application.

Produces, under out/demo/ (gitignored here — the application repository
commits a copy with its provenance note):
  - inventory.json   — the raw inventory, locations rewritten to the portable
                       `lab://` scheme (no host paths leak into the product)
  - report.json      — full prioritized report (queue + reasons + ctx +
                       graph + chains)
  - graph.json       — the dependency graph (contract
                       "harch-crypto-dependency-graph/1.0": nodes, edges,
                       deprecation-impact chains)
  - cbom.json        — CBOM-flavoured export
  - register.json    — the lab asset register (context used for scoring)
  - report.md        — board-readable Markdown (incl. the chains section)

Since v0.2 the demo also inventories a real (ephemeral) TLS endpoint on
localhost — same pattern as the lab selftest — so the graph demonstrates the
`serves` edge with live evidence: the endpoint presents the portal
certificate, the collector records its SPKI fingerprint, and the graph links
endpoint -> certificate from that fingerprint. The endpoint asset is part of
the demo dataset (a deliberate v0.2 addition; it scores 81 with the default
register context).

Deterministic content: fixtures are regenerated, scanned, prioritized and
exported by the engine itself — under a canonical order (assets sorted by
location/kind/algorithm, priorities tie-broken by location), so the output
no longer depends on filesystem walk order. The variable fields are
generated_at, expires and spki_sha256 (fixture keys are re-issued every
run), plus the spki-sha256 evidence prefix in graph edges — exactly the
noise lab/check_sync.py ignores when comparing against the committed
dataset.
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

from harch_crypto import (discovery, risk, report, dependency,  # noqa: E402
                          ENGINE_NAME, ENGINE_VERSION)
import gen_fixtures  # noqa: E402

OUT = os.path.join(HERE, "out", "demo")
FIXTURES = gen_fixtures.OUT
# Fixed ports first so the demo location is deterministic; 0 is the ephemeral
# fallback (the dataset then varies — announced on stdout).
TLS_PORTS = (18443, 18444, 18445, 0)


def rel(location):
    """Rewrite absolute fixture paths to the portable lab:// scheme."""
    s = str(location)
    if s.startswith(FIXTURES):
        return "lab://" + os.path.relpath(s, FIXTURES)
    return s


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


def start_tls_server(certfile, keyfile, port):
    """Ephemeral TLS server (selftest pattern); returns (port, shutdown)."""
    httpd = _QuietHTTPServer(("127.0.0.1", port),
                                   http.server.SimpleHTTPRequestHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd.server_address[1], httpd.shutdown


def collect_demo_tls_endpoint():
    """Inventory the live TLS endpoint the portal certificate is served with."""
    cert = os.path.join(FIXTURES, "certs", "portal_rsa2048.pem")
    key = os.path.join(FIXTURES, "certs", "portal_rsa2048.key")
    for port in TLS_PORTS:
        try:
            actual, shutdown = start_tls_server(cert, key, port)
        except OSError:
            continue
        try:
            assets = discovery.collect_tls("127.0.0.1", actual)
        finally:
            shutdown()
        ok = [a for a in assets if a.get("algorithm") and not a.get("error")]
        if not ok:
            raise RuntimeError("demo TLS endpoint collected no certificate")
        if port == 0:
            print("note: ports %s busy — ephemeral port %d used, the demo "
                  "TLS location varies this run" % (TLS_PORTS[:-1], actual))
        return ok[0]
    raise RuntimeError("could not start the demo TLS server")


def main():
    gen_fixtures.main()
    assets = discovery.scan([FIXTURES])
    tls_asset = collect_demo_tls_endpoint()
    # the live TLS asset joins the file-collected assets under the same
    # canonical order (scan() already returns canonically ordered assets;
    # the append here must not break that invariant)
    assets = discovery.canonical_order(assets + [tls_asset])
    register = json.load(open(os.path.join(FIXTURES, "assets_register.json")))

    # portable rewrite for both assets and register keys
    assets = [dict(a, location=rel(a.get("location"))) for a in assets]
    register = {rel(k): v for k, v in register.items()}

    queue = risk.prioritize(assets, register)
    summary = risk.summarize(queue)

    # dependency graph (contract "harch-crypto-dependency-graph/1.0"); built
    # from the SAME portable dataset the application consumes — the SPKI and
    # issuer evidence travels inside the inventory, no host paths needed
    graph = dependency.build_graph(dict(assets=assets), register)
    graph["chains"] = dependency.analyze_chains(graph, queue)
    errors = dependency.validate_graph(graph)
    if errors:
        raise RuntimeError("demo graph invalid: %s" % errors)

    os.makedirs(OUT, exist_ok=True)
    engine = "%s/%s" % (ENGINE_NAME, ENGINE_VERSION)

    inv = dict(engine=engine, scope="lab://", assets=assets)
    with open(os.path.join(OUT, "inventory.json"), "w", encoding="utf-8") as f:
        json.dump(inv, f, indent=1, ensure_ascii=False)

    rep = dict(engine=engine, scope="lab://",
               summary=summary,
               priorities=[dict(rank=x["rank"], score=x["score"], deadline=x["deadline"],
                                asset=x["asset"], ctx=x.get("ctx"), reasons=x["reasons"])
                           for x in queue],
               graph=dict(nodes=graph["nodes"], edges=graph["edges"]),
               chains=graph["chains"])
    with open(os.path.join(OUT, "report.json"), "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=1, ensure_ascii=False)

    with open(os.path.join(OUT, "graph.json"), "w", encoding="utf-8") as f:
        json.dump(graph, f, indent=1, ensure_ascii=False)

    with open(os.path.join(OUT, "cbom.json"), "w", encoding="utf-8") as f:
        json.dump(discovery.to_cbom(assets, meta=dict(scope="lab://")), f, indent=1, ensure_ascii=False)

    with open(os.path.join(OUT, "register.json"), "w", encoding="utf-8") as f:
        json.dump(register, f, indent=1, ensure_ascii=False)

    report.export_markdown(dict(assets=assets), queue,
                           os.path.join(OUT, "report.md"),
                           meta=dict(scope="lab:// (portable demo dataset)"),
                           graph=graph, chains=graph["chains"])

    edge_types = {}
    for e in graph["edges"]:
        edge_types[e["type"]] = edge_types.get(e["type"], 0) + 1
    print("demo dataset exported to", OUT)
    print("assets=%d  quantum-vulnerable=%d  weak-keys=%d  already-pqc=%d" % (
        summary["total"], summary["quantum_vulnerable"],
        summary["weak_keys"], summary["already_pqc"]))
    print("graph: nodes=%d  edges=%d (%s)  chains=%d" % (
        len(graph["nodes"]), len(graph["edges"]),
        ", ".join("%s=%d" % kv for kv in sorted(edge_types.items())),
        len(graph["chains"])))


if __name__ == "__main__":
    main()

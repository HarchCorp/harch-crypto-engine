#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harch CryptoMap engine — command line interface.

Commands:
  scan     inventory the cryptographic assets of an authorized scope
  tls      inventory a single live TLS endpoint
  graph    build the system-level dependency graph (nodes/edges/chains)
  report   inventory + prioritize + export (markdown / json / cbom) in one pass
  version  print engine name and version

Every command is defensive: discovery and classification only.
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

from . import (ENGINE_NAME, ENGINE_VERSION, scan as _scan, collect_tls,
               to_cbom, prioritize, summarize, export_markdown, export_json,
               build_graph, analyze_chains)


def _write(path, doc):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)


def _print_assets(assets):
    print("%d assets" % len(assets))
    for a in assets:
        print("  [%s] %s %s %s" % (a["kind"], a.get("algorithm") or a.get("error"),
                                   a.get("key_size") or "", a["location"]))


def cmd_scan(args):
    assets = _scan(args.scope)
    doc = dict(generated_at=datetime.now(timezone.utc).isoformat(),
               engine="%s/%s" % (ENGINE_NAME, ENGINE_VERSION), assets=assets)
    _write(args.out, doc)
    if args.cbom:
        _write(args.cbom, to_cbom(assets, meta=dict(scope=" ".join(args.scope))))
    _print_assets(assets)
    print("-> %s" % args.out)


def cmd_tls(args):
    assets = collect_tls(args.host, args.port)
    doc = dict(generated_at=datetime.now(timezone.utc).isoformat(),
               engine="%s/%s" % (ENGINE_NAME, ENGINE_VERSION), assets=assets)
    _write(args.out, doc)
    _print_assets(assets)
    print("-> %s" % args.out)


def _load_register(path):
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return {}


def _print_graph_summary(graph):
    nodes = graph["nodes"]
    edges = graph["edges"]
    systems = algorithms = assets = 0
    for n in nodes:
        if n["type"] == "system":
            systems += 1
        elif n["type"] == "algorithm":
            algorithms += 1
        else:  # asset nodes carry the inventory 'kind' verbatim as their type
            assets += 1
    edge_types = {}
    for e in edges:
        edge_types[e["type"]] = edge_types.get(e["type"], 0) + 1
    print("graph: nodes=%d (systems=%d, assets=%d, algorithms=%d)  edges=%d (%s)  chains=%d" % (
        len(nodes), systems, assets, algorithms, len(edges),
        ", ".join("%s=%d" % kv for kv in sorted(edge_types.items())),
        len(graph.get("chains") or [])))


def cmd_graph(args):
    """Build the dependency graph from an inventory (or a fresh scan) + register."""
    if args.scope:
        assets = _scan(args.scope)
        inventory = dict(generated_at=datetime.now(timezone.utc).isoformat(),
                         engine="%s/%s" % (ENGINE_NAME, ENGINE_VERSION),
                         assets=assets)
    elif args.inventory and os.path.isfile(args.inventory):
        with open(args.inventory, encoding="utf-8") as f:
            inventory = json.load(f)
        assets = inventory.get("assets") or []
    else:
        print("error: provide --inventory (a scan JSON) or --scope (authorized dirs)",
              file=sys.stderr)
        return 2
    register = _load_register(args.register)
    queue = prioritize(assets, register)  # existing risk results, never rescored
    graph = build_graph(inventory, register)
    graph["chains"] = analyze_chains(graph, queue)
    _write(args.out, graph)
    _print_graph_summary(graph)
    for c in (graph["chains"] or [])[:5]:
        print("  %3d  %-34s %s" % (c["score"], c["system"], " -> ".join(c["path"])))
    print("-> %s" % args.out)


def cmd_report(args):
    assets = _scan(args.scope)
    register = _load_register(args.register)
    queue = prioritize(assets, register)
    graph = build_graph(dict(assets=assets), register)
    graph["chains"] = analyze_chains(graph, queue)
    export_json(dict(assets=assets), queue, args.json,
                meta=dict(scope=" ".join(args.scope), register=args.register),
                graph=graph, chains=graph["chains"])
    if args.markdown:
        export_markdown(dict(assets=assets), queue, args.markdown,
                        meta=dict(scope=" ".join(args.scope)),
                        graph=graph, chains=graph["chains"])
    if args.cbom:
        _write(args.cbom, to_cbom(assets, meta=dict(scope=" ".join(args.scope))))
    summary = summarize(queue)
    print("assets=%d  quantum-vulnerable=%d  weak-keys=%d  already-pqc=%d" % (
        summary["total"], summary["quantum_vulnerable"],
        summary["weak_keys"], summary["already_pqc"]))
    _print_graph_summary(graph)
    print("top of the queue:")
    for x in queue[:5]:
        print("  %3d  %-28s %s" % (x["score"], x["asset"].get("algorithm") or "?",
                                   str(x["asset"].get("location"))[:64]))


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="harch-crypto",
        description="%s v%s — defensive cryptographic asset discovery and "
                    "post-quantum risk prioritization (Harch Cryptographic "
                    "Intelligence). Never attempts to break any mechanism." % (
                        ENGINE_NAME, ENGINE_VERSION))
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scan authorized files/directories for cryptographic assets")
    sc.add_argument("--scope", nargs="+", required=True, help="authorized files/dirs (read-only)")
    sc.add_argument("--out", default="cryptomap_inventory.json")
    sc.add_argument("--cbom", default=None, help="also write a CBOM-flavoured JSON here")
    sc.set_defaults(fn=cmd_scan)

    tl = sub.add_parser("tls", help="inventory a live TLS endpoint you are authorized to assess")
    tl.add_argument("--host", required=True)
    tl.add_argument("--port", type=int, default=443)
    tl.add_argument("--out", default="cryptomap_inventory.json")
    tl.set_defaults(fn=cmd_tls)

    gr = sub.add_parser(
        "graph", help="build the system-level dependency graph "
        "(business systems -> assets -> algorithms, with deprecation-impact chains)")
    gr.add_argument("--inventory", default=None,
                    help="a scan output JSON (or use --scope to scan now)")
    gr.add_argument("--scope", nargs="+", default=None,
                    help="authorized files/dirs to scan instead of --inventory")
    gr.add_argument("--register", default=None,
                    help="assets_register.json — validated context (protects / sensitivity / horizon / complexity)")
    gr.add_argument("--out", default="cryptomap_graph.json")
    gr.set_defaults(fn=cmd_graph)

    rp = sub.add_parser("report", help="scan + prioritize + export reports in one pass")
    rp.add_argument("--scope", nargs="+", required=True, help="authorized files/dirs (read-only)")
    rp.add_argument("--register", default=None,
                    help="assets_register.json — validated context (protects / sensitivity / horizon / complexity)")
    rp.add_argument("--json", default="cryptomap_report.json")
    rp.add_argument("--markdown", default=None, help="also write the board-readable Markdown report")
    rp.add_argument("--cbom", default=None, help="also write a CBOM-flavoured JSON")
    rp.set_defaults(fn=cmd_report)

    sub.add_parser("version", help="print engine version").set_defaults(
        fn=lambda a: print("%s %s" % (ENGINE_NAME, ENGINE_VERSION)))

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

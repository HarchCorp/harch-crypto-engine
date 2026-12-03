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


def _err(msg):
    """Print a user-input error to stderr; returns the exit code to propagate."""
    print("error: %s" % msg, file=sys.stderr)
    return 2


def _check_scope(paths):
    """Every scope path must exist — a typo would silently scan nothing.
    Returns an exit code, or None when the scope is valid."""
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        return _err("scope path(s) not found: %s (nothing was scanned)" % ", ".join(missing))
    return None


def cmd_scan(args):
    bad = _check_scope(args.scope)
    if bad is not None:
        return bad
    assets = _scan(args.scope)
    doc = dict(generated_at=datetime.now(timezone.utc).isoformat(),
               engine="%s/%s" % (ENGINE_NAME, ENGINE_VERSION), assets=assets)
    _write(args.out, doc)
    if args.cbom:
        _write(args.cbom, to_cbom(assets, meta=dict(scope=" ".join(args.scope))))
    _print_assets(assets)
    print("-> %s" % args.out)
    return 0


def cmd_tls(args):
    assets = collect_tls(args.host, args.port)
    doc = dict(generated_at=datetime.now(timezone.utc).isoformat(),
               engine="%s/%s" % (ENGINE_NAME, ENGINE_VERSION), assets=assets)
    _write(args.out, doc)
    _print_assets(assets)
    print("-> %s" % args.out)
    return 0


def _load_register(path):
    """Load and validate the asset register.

    Returns (register, error): error is None on success. The register is
    user input ("client-validated" context) — a wrong shape or a bad value
    must produce a clear message and exit code 2, never a traceback deep in
    the risk engine (score() stays strict as a library contract).
    """
    if not path:
        return {}, None
    if not os.path.isfile(path):
        return None, "register file not found: %s" % path
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except ValueError as e:
        return None, "register %s is not valid JSON: %s" % (path, e)
    if not isinstance(doc, dict):
        return None, ("register %s must be a JSON object mapping locations to "
                      "{protects, sensitivity, horizon, complexity} — got %s" % (path, type(doc).__name__))
    for loc, entry in doc.items():
        if not isinstance(entry, dict):
            return None, ("register entry for %r must be an object "
                          "{protects, sensitivity, horizon, complexity} — got %s" % (loc, type(entry).__name__))
        if "protects" in entry and not isinstance(entry["protects"], str):
            return None, "register entry for %r: 'protects' must be a string — got %r" % (loc, entry["protects"])
        for field in ("sensitivity", "horizon", "complexity"):
            if field in entry:
                try:
                    int(entry[field])
                except (TypeError, ValueError):
                    return None, ("register entry for %r: '%s' must be an integer "
                                  "— got %r" % (loc, field, entry[field]))
    return doc, None


def _warn_unmatched_register(register, assets):
    """A register key that matches no inventoried asset silently yields no
    protects edge and no chain (e.g. absolute register paths vs a scan run
    with relative --scope paths). Warn instead of failing — a register may
    legitimately cover more than one scan pass."""
    if not register:
        return
    locs = {str(a.get("location")) for a in (assets or [])}
    unmatched = [k for k in register if k not in locs]
    if unmatched:
        n = len(unmatched)
        print("warning: %d register %s match%s no inventoried asset (e.g. %r) — "
              "no protects edge/chain for them; check that scan locations equal "
              "register keys" % (
                  n, "entry" if n == 1 else "entries",
                  "es" if n == 1 else "", unmatched[0]),
              file=sys.stderr)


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
    register, err = _load_register(args.register)
    if err:
        return _err(err)
    if args.scope:
        bad = _check_scope(args.scope)
        if bad is not None:
            return bad
        assets = _scan(args.scope)
        inventory = dict(generated_at=datetime.now(timezone.utc).isoformat(),
                         engine="%s/%s" % (ENGINE_NAME, ENGINE_VERSION),
                         assets=assets)
    elif args.inventory:
        if not os.path.isfile(args.inventory):
            return _err("inventory file not found: %s (pass a scan JSON, or use --scope)"
                        % args.inventory)
        try:
            with open(args.inventory, encoding="utf-8") as f:
                inventory = json.load(f)
        except ValueError as e:
            return _err("inventory %s is not valid JSON: %s" % (args.inventory, e))
        if not isinstance(inventory, (dict, list)):
            return _err("inventory %s must be a scan JSON object or an asset list — got %s"
                        % (args.inventory, type(inventory).__name__))
        if isinstance(inventory, dict) and "assets" not in inventory:
            return _err("inventory %s has no 'assets' key — is this a scan output?"
                        % args.inventory)
        if isinstance(inventory, dict):
            assets = inventory.get("assets")
        else:  # a bare asset list is accepted (build_graph does too)
            assets = inventory
        if not isinstance(assets, list):
            return _err("inventory %s: 'assets' must be a list — got %s"
                        % (args.inventory, type(assets).__name__))
    else:
        return _err("provide --inventory (a scan JSON) or --scope (authorized dirs)")
    _warn_unmatched_register(register, assets)
    queue = prioritize(assets, register)  # existing risk results, never rescored
    graph = build_graph(inventory, register)
    graph["chains"] = analyze_chains(graph, queue)
    _write(args.out, graph)
    _print_graph_summary(graph)
    for c in (graph["chains"] or [])[:5]:
        print("  %3d  %-34s %s" % (c["score"], c["system"], " -> ".join(c["path"])))
    print("-> %s" % args.out)
    return 0


def cmd_report(args):
    bad = _check_scope(args.scope)
    if bad is not None:
        return bad
    register, err = _load_register(args.register)
    if err:
        return _err(err)
    assets = _scan(args.scope)
    _warn_unmatched_register(register, assets)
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
    return 0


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

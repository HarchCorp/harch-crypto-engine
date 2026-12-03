#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harch CryptoMap engine — command line interface.

Commands:
  scan     inventory the cryptographic assets of an authorized scope
  tls      inventory a single live TLS endpoint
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
               to_cbom, prioritize, summarize, export_markdown, export_json)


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


def cmd_report(args):
    assets = _scan(args.scope)
    register = {}
    if args.register and os.path.isfile(args.register):
        register = json.load(open(args.register, encoding="utf-8"))
    queue = prioritize(assets, register)
    export_json(dict(assets=assets), queue, args.json,
                meta=dict(scope=" ".join(args.scope), register=args.register))
    if args.markdown:
        export_markdown(dict(assets=assets), queue, args.markdown,
                        meta=dict(scope=" ".join(args.scope)))
    if args.cbom:
        _write(args.cbom, to_cbom(assets, meta=dict(scope=" ".join(args.scope))))
    summary = summarize(queue)
    print("assets=%d  quantum-vulnerable=%d  weak-keys=%d  already-pqc=%d" % (
        summary["total"], summary["quantum_vulnerable"],
        summary["weak_keys"], summary["already_pqc"]))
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

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dataset sync check — harch-crypto-engine export vs harch-cryptomap data/lab.

The demo dataset committed in harch-cryptomap `data/lab/` is produced by this
engine (`lab/export_demo.py`) and hand-copying it is a convention a human can
forget. This script replaces the convention with a machine check: a fresh
export must reproduce the committed dataset, modulo the fields that vary on
every run by design (fixture certificates are regenerated — expiry and SPKI
fingerprints change; so does the generation timestamp).

Noise handled (values ignored, presence still required):
  - ``generated_at``            — run timestamp (report/graph/cbom)
  - ``expires``                 — fixture certs are re-issued each run
  - ``spki_sha256``             — fresh RSA keys each run → new fingerprints
  - ``evidence: "spki-sha256:…"`` — the fingerprint prefix inside graph edges

Everything else — scores, ranks, reasons, node/edge structure, chains, report
rows — must match exactly. A failure means either a hand-edited dataset, or an
engine change that altered the export: refresh with
``harch-cryptomap/scripts/refresh_demo.sh`` and re-run parity tests.

Exit codes:
  0  datasets in sync
  1  divergence (first differences printed)
  2  usage / unreadable input
  3  engine version pin mismatch — the dataset records engine A, this export
      is engine B. Expected while a version bump travels between repos; the
      engine-side CI maps this to a notice, the cryptomap-side CI fails on it.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

DATASET_FILES = ("inventory.json", "report.json", "graph.json",
                 "cbom.json", "register.json", "report.md")
# documented non-engine files allowed to sit next to the dataset
DATASET_EXTRAS_OK = {"PROVENANCE.md"}

# keys whose VALUES are per-run noise; PRESENCE is still enforced
NOISE_KEYS = {"generated_at", "expires", "spki_sha256"}
SPKI_EVIDENCE = re.compile(r"spki-sha256:[0-9a-f]+")
MD_GENERATED = re.compile(r"^\*\*Generated:\*\*.*$")


def normalize_leaf(value, key=None):
    """Normalize one scalar for comparison (spki-derived evidence only)."""
    if isinstance(value, str):
        if key == "evidence" or SPKI_EVIDENCE.search(value):
            return SPKI_EVIDENCE.sub("spki-sha256:<noise>", value)
    return value


def walk(a, b, path, diffs, key=None):
    """Deep compare a/b; collect human-readable differences into diffs."""
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                side = "fresh-export-only" if k in a else "committed-dataset-only"
                diffs.append("%s.%s: key %s" % (path, k, side))
            elif k in NOISE_KEYS:
                continue  # value is per-run noise; presence already enforced
            else:
                walk(a[k], b[k], "%s.%s" % (path, k), diffs, key=k)
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            diffs.append("%s: length %d (fresh) vs %d (committed)"
                         % (path, len(a), len(b)))
            return
        for i, (x, y) in enumerate(zip(a, b)):
            walk(x, y, "%s[%d]" % (path, i), diffs, key=key)
    else:
        x, y = normalize_leaf(a, key), normalize_leaf(b, key)
        if type(x) is not type(y):
            diffs.append("%s: type %s vs %s (%r vs %r)"
                        % (path, type(x).__name__, type(y).__name__, a, b))
        elif x != y:
            diffs.append("%s: %r (fresh) vs %r (committed)" % (path, a, b))


def normalize_md(text):
    """Line-normalize report.md for comparison (Generated line, spki hex)."""
    out = []
    for line in text.splitlines():
        if MD_GENERATED.match(line):
            line = MD_GENERATED.sub("**Generated:** <noise>", line)
        if SPKI_EVIDENCE.search(line):
            line = SPKI_EVIDENCE.sub("spki-sha256:<noise>", line)
        out.append(line)
    return out


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def compare_datasets(fresh_dir, dataset_dir, max_diffs=20):
    """Compare a fresh export against a committed dataset.

    Returns (n_files, diffs). Raises OSError/ValueError on unreadable input.
    """
    diffs = []
    n = 0
    for name in DATASET_FILES:
        fresh = os.path.join(fresh_dir, name)
        comm = os.path.join(dataset_dir, name)
        if not os.path.isfile(fresh):
            raise OSError("missing from fresh export: %s" % fresh)
        if not os.path.isfile(comm):
            raise OSError("missing from committed dataset: %s" % comm)
        n += 1
        if name.endswith(".json"):
            a, b = read_json(fresh), read_json(comm)
        else:
            a = normalize_md(open(fresh, encoding="utf-8").read())
            b = normalize_md(open(comm, encoding="utf-8").read())
        file_diffs = []
        walk(a, b, name, file_diffs)
        if file_diffs:
            diffs.append("%s — %d difference(s)" % (name, len(file_diffs)))
            diffs.extend("    " + d for d in file_diffs[:max_diffs])
            if len(file_diffs) > max_diffs:
                diffs.append("    … %d more" % (len(file_diffs) - max_diffs))
    # non-engine files sitting in the dataset dir: allowed only if documented
    extras = sorted(set(os.listdir(dataset_dir)) - set(DATASET_FILES)
                    - DATASET_EXTRAS_OK)
    if extras:
        diffs.append("dataset-dir: unexpected non-engine files %s" % extras)
    return n, diffs


def recorded_engine_version(dataset_dir):
    inv = read_json(os.path.join(dataset_dir, "inventory.json"))
    return str(inv.get("engine", ""))


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="check a fresh engine export against the committed "
                    "harch-cryptomap demo dataset (per-run noise ignored)")
    ap.add_argument("fresh_dir", help="lab/out/demo from a fresh export")
    ap.add_argument("dataset_dir", help="harch-cryptomap/data/lab checkout")
    ap.add_argument("--max-diffs", type=int, default=20,
                    help="differences printed per file (default 20)")
    args = ap.parse_args(argv)

    for d in (args.fresh_dir, args.dataset_dir):
        if not os.path.isdir(d):
            print("check_sync: no such directory: %s" % d, file=sys.stderr)
            return 2

    # engine version pin: the dataset must record the engine that exports it
    try:
        fresh_ver = recorded_engine_version(args.fresh_dir)
        comm_ver = recorded_engine_version(args.dataset_dir)
    except (OSError, ValueError) as e:
        print("check_sync: unreadable inventory.json (%s)" % e, file=sys.stderr)
        return 2
    if fresh_ver != comm_ver:
        print("check_sync: engine pin mismatch — dataset records %r but this "
              "export is %r." % (comm_ver, fresh_ver))
        print("  refresh the dataset (harch-cryptomap: "
              "./scripts/refresh_demo.sh) or release/retag the engine.")
        return 3

    try:
        n, diffs = compare_datasets(args.fresh_dir, args.dataset_dir,
                                    max_diffs=args.max_diffs)
    except (OSError, ValueError) as e:
        print("check_sync: %s" % e, file=sys.stderr)
        return 2

    if diffs:
        print("check_sync: DIVERGENT — %d file(s) differ from a fresh engine "
              "export (noise-normalized):" % len([d for d in diffs
                                                  if not d.startswith(" ")]))
        for line in diffs:
            print("  " + line)
        print("  the committed dataset is not a faithful export of engine %r "
              "— regenerate it (harch-cryptomap: ./scripts/refresh_demo.sh) "
              "or fix the regression above." % comm_ver)
        return 1

    print("check_sync: OK — %d engine files reproduced exactly by a fresh "
          "export of %s (noise: generated_at, expires, spki_sha256, "
          "spki-sha256 evidence)." % (n, comm_ver))
    return 0


if __name__ == "__main__":
    sys.exit(main())

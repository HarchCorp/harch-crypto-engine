#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harch CryptoMap engine — report export (v0.2).

Produces the deliverable a security leader can hand to their board
(Chantier 30, success criterion #6): a Markdown report + a machine-readable
JSON, both derived from the inventory and the risk queue. No invented facts:
every line comes from the scan output or the register the client validated.

Since v0.2 the report also carries the dependency graph: the JSON gains two
ADDITIVE top-level keys ("graph": nodes+edges, "chains": deprecation-impact
chains) and the Markdown gains a "Dependency chains" section. All v0.1.0
keys and sections are unchanged — existing consumers are unaffected.
"""
import json
from datetime import datetime, timezone

from . import ENGINE_NAME, ENGINE_VERSION


def export_markdown(inv, queue, out_path, meta=None, graph=None, chains=None):
    lines = []
    ap = lines.append
    ap("# Cryptographic inventory and post-quantum exposure — lab report")
    ap("")
    ap("_%s v%s — defensive discovery. "
       "This document is generated from a scoped inventory; it contains no claim "
       "about breaking, stressing or weakening any cryptographic mechanism._" % (ENGINE_NAME, ENGINE_VERSION))
    ap("")
    ap("**Generated:** %s  " % datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    ap("**Scope:** %s  " % (meta or {}).get("scope", "laboratory fixtures"))
    ap("**Method:** NIST IR 8547 timeline (deprecation after 2030, disallowance "
       "after 2035); priorities computed by the documented, reproducible risk engine.")
    ap("")

    # ---- executive summary
    qv = [x for x in queue if any("quantum-vulnerable" in r for r in x["reasons"])]
    weak = [x for x in queue if any("below the accepted minimum" in r for r in x["reasons"])]
    pqc = [x for x in queue if any("post-quantum standard" in r for r in x["reasons"])]
    ap("## 1. Executive summary")
    ap("")
    ap("| Metric | Value |")
    ap("|---|---|")
    ap("| Cryptographic assets inventoried | %d |" % len(queue))
    ap("| Quantum-vulnerable mechanisms (Shor) | %d |" % len(qv))
    ap("| Keys below accepted minimum | %d |" % len(weak))
    ap("| Already post-quantum | %d |" % len(pqc))
    ap("")
    if qv:
        ap("The estate depends on public-key mechanisms that NIST IR 8547 deprecates "
           "after 2030 and disallows after 2035. Data whose confidentiality must "
           "outlive those dates is exposed to harvest-now-decrypt-later collection "
           "today. The priorities below sequence the replacement work.")
        ap("")

    # ---- inventory table
    ap("## 2. Inventory")
    ap("")
    ap("| # | Kind | Algorithm | Key size | Location |")
    ap("|---|---|---|---|---|")
    for i, x in enumerate(queue, 1):
        a = x["asset"]
        ap("| %d | %s | %s | %s | `%s` |" % (
            i, a.get("kind"), a.get("algorithm") or a.get("error") or "?",
            a.get("key_size") or "—", str(a.get("location"))[:72]))
    ap("")

    # ---- priorities
    ap("## 3. Priority queue")
    ap("")
    ap("Score and deadline are computed by the documented risk engine "
       "(weights fixed in `harch_crypto/risk.py`; same input, same output).")
    ap("")
    ap("| Rank | Score | Deadline | Asset | Why |")
    ap("|---|---|---|---|---|")
    for x in queue[:25]:
        why = x["reasons"][0] if x["reasons"] else ""
        a = x["asset"]
        ap("| %d | %d | %s | %s `%s` | %s |" % (
            x["rank"], x["score"], x["deadline"] or "—",
            a.get("algorithm") or "?", str(a.get("location"))[:48], why[:90]))
    ap("")

    # ---- dependencies (what each asset protects)
    ap("## 4. Dependencies")
    ap("")
    ap("Each mechanism is tied to the data it protects and that data's "
       "confidentiality horizon, as validated in the asset register.")
    ap("")
    ap("| Location | Protects | Sensitivity | Horizon |")
    ap("|---|---|---|---|")
    for x in queue:
        ctx = x.get("ctx") or {}
        if ctx:
            ap("| `%s` | %s | %s/5 | %s |" % (
                str(x["asset"].get("location"))[:56], ctx.get("protects", "—"),
                ctx.get("sensitivity", "?"), ctx.get("horizon", "?")))
    ap("")

    # ---- roadmap
    ap("## 5. Sequenced roadmap")
    ap("")
    phases = [("Now – 6 months", "Replace broken mechanisms and undersized keys; freeze new deployments of quantum-vulnerable mechanisms for long-horizon data."),
              ("6 – 18 months", "Pilot hybrid key establishment (ML-KEM per FIPS 203) on the highest-sensitivity flows; build crypto agility into the two most complex dependencies."),
              ("18 – 36 months", "Migrate remaining quantum-vulnerable mechanisms ahead of the 2030 deprecation; verify against the 2031 federal signature deadline where applicable.")]
    for t, d in phases:
        ap("- **%s.** %s" % (t, d))
    ap("")
    # ---- dependency chains (v0.2, additive — only when graph data is passed)
    if chains is None and isinstance(graph, dict):
        chains = graph.get("chains")
    if chains is not None:
        ap("## 6. Dependency chains")
        ap("")
        ap("When NIST IR 8547 deprecates quantum-vulnerable public-key mechanisms "
           "after 2030, these business systems are exposed through the paths "
           "below. Scores, deadlines and reasons come from the risk engine's "
           "existing results for the terminal asset of each chain.")
        ap("")
        if chains:
            labels = {n["id"]: n.get("label") or n["id"]
                      for n in (graph or {}).get("nodes", [])}
            ap("| System | Exposure path | Score | Deadline | Paths |")
            ap("|---|---|---|---|---|")
            for c in chains[:25]:
                path = " → ".join(labels.get(i, i) for i in c["path"])
                ap("| %s | %s | %d | %s | %d |" % (
                    labels.get(c["system"], c["system"]), path,
                    c["score"], c["deadline"], c["paths_count"]))
            if len(chains) > 25:
                ap("| … | %d more chains (see the JSON export) | | | |" % (len(chains) - 25))
        else:
            ap("_No deprecation-impact chain found: no business system reaches a "
               "quantum-vulnerable algorithm through the evidenced graph._")
        ap("")

    ap("_Laboratory report from the Harch Cryptographic Intelligence branch. "
       "The prototype runs on laboratory infrastructure only; commercial "
       "engagements run under written authorization on a scope defined with the client._")
    ap("")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return out_path


def export_json(inv, queue, out_path, meta=None, graph=None, chains=None):
    doc = dict(
        generated_at=datetime.now(timezone.utc).isoformat(),
        engine="%s/%s" % (ENGINE_NAME, ENGINE_VERSION),
        meta=meta or {},
        inventory=inv,
        priorities=[dict(rank=x["rank"], score=x["score"], deadline=x["deadline"],
                         asset=x["asset"], ctx=x.get("ctx"), reasons=x["reasons"])
                    for x in queue])
    if graph is not None:
        # v0.2, additive: the dependency graph (nodes + edges) and the
        # deprecation-impact chains. Existing keys stay byte-identical.
        doc["graph"] = dict(nodes=graph.get("nodes") or [],
                            edges=graph.get("edges") or [])
    if chains is not None:
        doc["chains"] = chains
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
    return out_path

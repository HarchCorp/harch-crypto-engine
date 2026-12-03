#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Export the canonical lab demo dataset for the Harch CryptoMap application.

Produces, under out/demo/ (gitignored here — the application repository
commits a copy with its provenance note):
  - inventory.json   — the raw inventory, locations rewritten to the portable
                       `lab://` scheme (no host paths leak into the product)
  - report.json      — full prioritized report (queue + reasons + ctx)
  - cbom.json        — CBOM-flavoured export
  - register.json    — the lab asset register (context used for scoring)

Deterministic content: fixtures are regenerated, scanned, prioritized and
exported by the engine itself. The only variable field is generated_at.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)

from harch_crypto import discovery, risk, report  # noqa: E402
import gen_fixtures  # noqa: E402

OUT = os.path.join(HERE, "out", "demo")
FIXTURES = gen_fixtures.OUT


def rel(location):
    """Rewrite absolute fixture paths to the portable lab:// scheme."""
    s = str(location)
    if s.startswith(FIXTURES):
        return "lab://" + os.path.relpath(s, FIXTURES)
    return s


def main():
    gen_fixtures.main()
    assets = discovery.scan([FIXTURES])
    register = json.load(open(os.path.join(FIXTURES, "assets_register.json")))

    # portable rewrite for both assets and register keys
    assets = [dict(a, location=rel(a.get("location"))) for a in assets]
    register = {rel(k): v for k, v in register.items()}

    queue = risk.prioritize(assets, register)
    summary = risk.summarize(queue)

    os.makedirs(OUT, exist_ok=True)

    inv = dict(engine="harch-crypto-engine/0.1.0", scope="lab://", assets=assets)
    with open(os.path.join(OUT, "inventory.json"), "w", encoding="utf-8") as f:
        json.dump(inv, f, indent=1, ensure_ascii=False)

    rep = dict(engine="harch-crypto-engine/0.1.0", scope="lab://",
               summary=summary,
               priorities=[dict(rank=x["rank"], score=x["score"], deadline=x["deadline"],
                                asset=x["asset"], ctx=x.get("ctx"), reasons=x["reasons"])
                           for x in queue])
    with open(os.path.join(OUT, "report.json"), "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=1, ensure_ascii=False)

    with open(os.path.join(OUT, "cbom.json"), "w", encoding="utf-8") as f:
        json.dump(discovery.to_cbom(assets, meta=dict(scope="lab://")), f, indent=1, ensure_ascii=False)

    with open(os.path.join(OUT, "register.json"), "w", encoding="utf-8") as f:
        json.dump(register, f, indent=1, ensure_ascii=False)

    report.export_markdown(dict(assets=assets), queue,
                           os.path.join(OUT, "report.md"),
                           meta=dict(scope="lab:// (portable demo dataset)"))

    print("demo dataset exported to", OUT)
    print("assets=%d  quantum-vulnerable=%d  weak-keys=%d  already-pqc=%d" % (
        summary["total"], summary["quantum_vulnerable"],
        summary["weak_keys"], summary["already_pqc"]))


if __name__ == "__main__":
    main()

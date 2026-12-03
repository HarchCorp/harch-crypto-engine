# CRYPTO ENGINE STATE

## Status

Healthy — pushed clean on `main` at 7f12401; 62/62 unit tests, selftest 31/31, zero output-format drift. Last updated 2026-12-04.

## What the project is

`harch-crypto-engine` (v0.2.0) is the Cryptographic Intelligence engine of the
HarchCorp ecosystem: a **stdlib-only** Python library + `harch-crypto` CLI
(zero third-party dependencies — a security property, preserved) that (1)
discovers cryptographic assets (X.509 certs/keys via `openssl`, live TLS via
stdlib `ssl`, SSH host keys, JOSE artefacts, source references), (2) scores
post-quantum migration risk against NIST IR 8547 (public-key deprecation
after 2030, disallowance after 2035) with fixed documented weights, (3)
builds a system dependency graph (schema `harch-crypto-dependency-graph/1.0`,
5 evidence-derived edge types, deprecation-impact chains), and (4) exports
Markdown/JSON/CBOM reports. **The `harch-cryptomap` application (another
repo) consumes `report.json`/`graph.json` through the frozen 1.0 contract and
runs parity tests — no output schema change is allowed without coordination.**

## Architecture map

- `harch_crypto/discovery.py` — collectors + `norm_dn` DN normalization + SPKI
  SHA-256 fingerprints (openssl subprocess, read-only) + `to_cbom`.
- `harch_crypto/risk.py` — knowledge base `KB` (algorithm -> family / qv /
  min_ok / NIST class), `NIST_DATES`, fixed weights, `classify` → `score` →
  `prioritize` → `summarize` (pure, deterministic).
- `harch_crypto/dependency.py` — `build_graph` (system/asset/algorithm nodes;
  `protects`/`key_match`/`issued_by`/`serves`/`uses_algorithm` edges, each
  evidence-backed), `analyze_chains` (per (system, qv-algorithm) pair, scores
  verbatim from risk results), `validate_graph` (contract check).
- `harch_crypto/report.py` — Markdown + JSON export (v0.2 additive `graph`/
  `chains` keys).
- `harch_crypto/cli.py` — `scan` / `tls` / `graph` / `report` / `version`.
- `lab/gen_fixtures.py` → `lab/out/fixtures/` (gitignored: lab root CA
  RSA-3072, RSA-1024/RSA-2048 leaves, ECDSA P-256, JWTs, JWK, sources,
  `assets_register.json`).
- `lab/selftest.py` — 31-check full-pipeline test incl. live ephemeral TLS
  server; writes `qa/` evidence. `lab/export_demo.py` — canonical demo
  dataset (`lab://` portable locations) consumed by harch-cryptomap.
- `tests/` — 62 unit tests (engine, dependency graph, CLI).
- `.github/workflows/ci.yml` — ubuntu-24.04, Python 3.9–3.12: `pip install .`
  → `python3 -m unittest discover -s tests -v` → `python3 lab/selftest.py` →
  CLI smoke.

Pipeline: fixtures → `scan` (discovery) → `prioritize` (risk) →
`build_graph` + `analyze_chains` → exports (report.json/graph.json/CBOM/MD).

## What works

- Full unit suite **62/62** (`python3 -m unittest discover -s tests`).
- Lab selftest **31/31** (`python3 lab/selftest.py`), including the v0.1.0
  score-baseline check (zero drift) and one check per edge type.
- CLI: `version`, `scan`, `tls`, `graph`, `report` all run clean; user-input
  errors exit 2 with one-line messages (no tracebacks); unmatched-register
  warning works.
- `lab/export_demo.py` re-exported and verified **byte-identical to the
  0.2.0 baseline** modulo per-run noise (`generated_at`, regenerated SPKI/
  expiry, ephemeral TLS port) — the cryptomap parity contract holds.
- CI green on Python 3.9–3.12 (ubuntu-24.04, openssl 3.0.x) per repo
  history; local verification on Python 3.12.16 / OpenSSL 3.5.7.

## What is broken or incomplete

Nothing broken at HEAD. Known gaps (ranked) below.

## Work completed this session (2026-12-04)

1. `f959b5ef2fa320c14fbb62feaf634d23ae2ea344` — `fix(moteur — classification
   & collecte)`: W_SHA1 now applied to certificates actually signed with
   `sha1WithRSAEncryption` (was silently skipped; scored 86, now 86+30 — no
   pre-existing score moved); MD5 signature path → W_BROKEN (MD5 was absent
   from the KB); KB families `md5`/`dsa`/`ssh-dss`/`x25519`/`x448`/`ed448`;
   Ed25519/X25519/DSA private keys were mislabelled `algorithm="ec"` because
   `openssl ec` parses any key since 3.x — EC branch now requires curve-OID
   evidence, new DSA + generic `pkey` (named-header) branches; DSA-1024 now
   flagged weak (min 2048); `norm_dn` equates openssl 1.1.x/LibreSSL
   slash-format DNs with one-line; JWK compact-JSON regex captured garbage
   past the closing quote; MD5 source references collected; +17 unit tests.
2. `fa265dd4fc0e6ac2f712b045b1366313bf1308d1` — `fix(cli & validation du
   graphe)`: graceful exit-2 errors (nonexistent `--scope`, missing/malformed
   `--inventory` JSON, bare asset list now accepted, missing/malformed/
   mistyped `--register` — a non-integer sensitivity used to traceback inside
   `risk.score`); stderr warning when register keys match no asset (the
   silent relative-vs-absolute path trap → 0-chain graphs); explicit exit 0;
   `validate_graph` no longer crashes on a node without an id; +16 CLI tests
   + contract-rejection tests.
3. `7f12401299622195bb14c71795649f76be404610` — `docs(changelog & preuves
   qa)`: CHANGELOG "Unreleased" section (loudly documents that **no output
   format changed** and the version string intentionally stays 0.2.0), README
   test-section accuracy, refreshed `qa/` evidence.

All three pushed to `origin/main` (41c80de..7f12401), GPG-signed ("Good
signature from Vitalcheffe").

## Tests & verification (commands + results)

- `python3 -m unittest discover -s tests` → **Ran 62 tests … OK** (was 38).
- `python3 lab/selftest.py` → **31/31 checks passed**, `qa/selftest.json`
  rewritten (includes the v0.1.0 score baseline: zero drift).
- `python3 lab/export_demo.py` → exit 0; `assets=16 quantum-vulnerable=13
  weak-keys=2 already-pqc=1`; `nodes=34 edges=33 chains=9`.
- Parity: `/home/z/my-project/scripts/agent3_parity.py` → **IDENTICAL**
  report.json/graph.json/inventory.json/cbom.json/register.json/report.md vs
  the pre-change baseline (mod per-run fixture noise).
- Audit probes: `/home/z/my-project/scripts/agent3_audit.py` — all 5 failure
  modes now produce clean errors/exit codes (was: 2 crashes, 2 silent
  successes).
- `git push origin main` → 41c80de..7f12401; `git log --show-signature -1` →
  Good signature (EDDSA key 68A077D4…).

## Findings not yet fixed (ranked)

1. **No git tags/releases exist** (`git ls-remote --tags origin` is empty)
   although v0.1.0/v0.2.0 are "released" in the CHANGELOG. Recommend tagging
   `v0.2.0` at 41c80de (or at the coordinated next bump) — release tagging
   was not in this session's mandate.
2. **Engine version coordination**: fixes are documented under CHANGELOG
   "Unreleased" and the `engine` string stays `0.2.0` deliberately (moving it
   could break harch-cryptomap parity assertions on report metadata). Next
   coordinated release should decide 0.2.1 + tag.
3. **Public-key PEM files (SPKI) are not inventoried**: `openssl pkey -pubin`
   would collect them (kind `public-key`); skipped — new asset kind = output
   surface, needs a product decision.
4. **JWKs with `crv` but no `alg`** capture algorithm `P-256` → classified
   "unknown algorithm — manual review" (score 0). Fixing needs either a kty-
   aware classify or an asset-field change — deferred (asset-shape changes
   risk the parity contract).
5. **SSH host keys carry no SPKI** (`ssh-keyscan` output), so the `serves`
   edge can never originate from an SSH endpoint; docstring in
   `dependency.py` mentions TLS/SSH for `serves`. Minor doc/impl mismatch.
6. **`export_demo.py`/`selftest.py` ephemeral TLS servers print a
   `BrokenPipeError` traceback to stderr** when the probe disconnects
   (harmless; `socketserver` default error handler). Cosmetic; lab-only.
7. **MD2/MD4** signature hashes are not in the KB (only MD5). Rare; can be
   added with the same pattern if ever seen in the field.
8. `_not_after_epoch` relies on the C locale for `%b` month parsing (true on
   CI and standard installs); exotic locales could miss `expires`.

## Blockers & access limitations

- No GitHub MCP tools available in this session: open issues/PRs and
  releases were NOT inspected (only `git ls-remote` for tags, which shows
  none). No `gh` CLI auth either. Nothing else blocked.
- Analysis scripts live outside the repo: `/home/z/my-project/scripts/
  agent3_audit.py`, `agent3_parity.py` (not committed — repo policy keeps the
  repo to engine + tests + qa evidence).

## Exact next steps (ranked)

1. Tag `v0.2.0` (and `v0.1.0` at ebd6671) once the lead confirms tag policy;
   coordinate a `0.2.1` version bump with the harch-cryptomap team (their
   parity tests should be checked against the `engine` metadata string
   before the bump).
2. Product decision + implementation for public-key (SPKI) PEM collection
   and crv-only JWK classification (both change asset shapes → additive +
   coordinated with harch-cryptomap).
3. Add SPKI evidence for SSH endpoints (derive from the ssh-keyscan base64
   blob) if the product wants `serves` edges from SSH.
4. Silence the lab TLS server's BrokenPipe noise (override `handle_error`).
5. Optional: extend `_not_after_epoch` with a locale-independent month map.

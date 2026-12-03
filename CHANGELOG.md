# Changelog — Harch CryptoMap Engine

## 0.2.0 — 2026-12-03

System-level cryptographic dependency graph — Chantier 30 success
criterion #2. The risk engine (`harch_crypto/risk.py`) and every pre-existing
risk score are unchanged; all v0.2 additions are additive.

- `harch_crypto/dependency.py` (new) — builds the dependency graph
  "harch-crypto-dependency-graph/1.0": system nodes (one per distinct asset
  register "protects" value), asset nodes, algorithm nodes (family and
  quantum classification exactly as `risk.py` computes them), and five
  evidence-derived edge types: `protects` (asset register), `key_match`
  (identical SPKI SHA-256, openssl-derived), `issued_by` (issuer DN matches
  an inventory certificate — CA nodes are never invented), `serves` (TLS
  endpoint presenting an inventory certificate's SPKI), `uses_algorithm`
  (inventory). `analyze_chains` computes deprecation-impact chains per
  (system, quantum-vulnerable algorithm) pair: deadline from the existing
  NIST IR 8547 timeline (2030), score/reasons taken verbatim from the
  existing risk results of the terminal asset — nothing is rescored.
  Deterministic output (sorted nodes/edges/chains; only `generated_at`
  varies).
- `harch_crypto/discovery.py` — collectors additionally record the graph
  evidence: certificates carry `issuer` (DN) and `spki_sha256`, private keys
  and TLS endpoints carry `spki_sha256`. Additive fields; the risk engine
  ignores them. `ENGINE_VERSION` bumped to 0.2.0. subject/issuer DNs are
  normalized at parse time (`norm_dn`) so the same DN compares equal whatever
  the local openssl build prints (3.0.x pads ` = ` separators, 3.4+ is
  compact) — found on CI runners where the lab CA check failed.
- `harch_crypto/report.py` — report JSON gains two additive top-level keys
  `graph` (nodes+edges) and `chains`; the Markdown report gains a
  "Dependency chains" section. All v0.1.0 keys and sections unchanged.
- `harch_crypto/cli.py` — new `graph` subcommand
  (`harch-crypto graph --inventory inv.json --register reg.json --out
  graph.json`, or `--scope` to scan first); `report` now builds the graph and
  chains in the same pass.
- CBOM export (`to_cbom`) intentionally unchanged: its flat asset list has
  no node identity, so mapping graph edges into it would distort the
  existing shape — `graph.json` is the dependency carrier.
- `lab/gen_fixtures.py` — new lab root CA (RSA-3072, CN=lab-root-ca.harch)
  that signs the RSA leaf certificates (leaf key material, algorithms, key
  sizes, subjects and signatures unchanged, so pre-existing risk scores are
  identical). The CA certificate and its private key are new inventory
  assets; the CA certificate has a register entry ("lab root of trust").
  Deliberate deviation: the ECDSA P-256 leaf stays self-signed — an RSA-CA
  signature would change its `signature` field and, through the
  signature-fallback in the unchanged `risk.classify()`, its score.
- `lab/selftest.py` — extended from 18 to 31 checks (graph contract
  validation, one check per edge type, chains, determinism, report keys,
  pre-existing scores unchanged).
- `lab/export_demo.py` — the demo dataset gains `graph.json` and a live
  (ephemeral, localhost) TLS endpoint asset so the `serves` edge is
  demonstrated with real evidence; engine strings now use
  `ENGINE_VERSION` instead of hardcoded "0.1.0".
- `tests/test_dependency.py` (new) — 14 unit tests on self-generated
  openssl fixtures (nodes, all five edge types, chains, best-path/
  paths_count, determinism, v0.1.0-inventory fallback).

## 0.1.0 — 2026-12-03

First packaged release, extracted from `HarchCorp/harch-security`
(`cryptomap/` laboratory prototype v0, Chantier 30) into a dedicated
repository.

- `harch_crypto/discovery.py` — defensive collectors (certfiles, live TLS,
  SSH host keys, JOSE artefacts, source references) + CBOM-flavoured export.
  Unchanged from prototype v0.
- `harch_crypto/risk.py` — deterministic risk engine, fixed documented
  weights, NIST IR 8547 timeline. Unchanged from prototype v0.
- `harch_crypto/report.py` — board-readable Markdown + machine-readable JSON
  report export.
- `harch_crypto/cli.py` — `harch-crypto` CLI (scan / tls / report / version).
- `lab/` — fixture generator + full-pipeline selftest (18 checks) on
  laboratory infrastructure only.
- `tests/` — unit tests (knowledge base, classification, scoring, ordering,
  CBOM structure, report sections).
- CI (GitHub Actions): unit tests + lab selftest on Python 3.9–3.12.

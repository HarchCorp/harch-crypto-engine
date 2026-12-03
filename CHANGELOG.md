# Changelog — Harch CryptoMap Engine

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

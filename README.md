# Harch CryptoMap Engine

Cryptographic asset discovery and post-quantum risk prioritization engine for
the **Harch Cryptographic Intelligence & Post-Quantum Readiness** branch
(HarchCorp). This repository is the *engineering* side of the branch: it
inventories **where an estate depends on cryptographic mechanisms**, classifies
that exposure against the published NIST timeline, and produces the reports a
security leader can act on.

**Defensive only.** The engine discovers and classifies. It never attempts to
break, stress or weaken any cryptographic mechanism. See the
[separation charter](#separation-charter-research-vs-commerce).

Part of the ecosystem:

| Repository | Role |
|---|---|
| `HarchCorp/harch-security` | Corporate website + service offer (`harchsecurity.tech`) |
| `HarchCorp/harch-crypto-engine` | **This repository** — discovery / risk / reporting engine |
| `HarchCorp/harch-cryptomap` | Product application (dashboard) |
| `HarchCorp/harch-crypto-lab` | Mathematical research laboratory (strictly separated) |
| `HarchCorp/harch-crypto-docs` | Ecosystem documentation, ADRs, methodology |

## What it does

1. **Discovery** (`harch_crypto/discovery.py`) — inventories where an estate
   depends on cryptographic mechanisms:
   - X.509 certificates, keys and published public keys on disk (`openssl`
     CLI — no dependencies; OpenSSH-format `.pub` lines parsed from the
     wire format by `harch_crypto/spki.py`)
   - live TLS endpoints (stdlib `ssl`: certificate, protocol version, cipher)
   - SSH host keys (`ssh-keyscan`, optional) — each recognized key carries
     its exact size and SPKI SHA-256 fingerprint derived from the wire
     format, so the graph can link an SSH endpoint to matching key material
   - JOSE artefacts (JWT algorithms, JWK key types) in files
   - cryptographic references in source code (RSA, EC, Ed25519, SHA-1, SHA-2,
     AES, 3DES, ML-KEM, ML-DSA)
2. **Risk prioritization** (`harch_crypto/risk.py`) — a documented,
   deterministic scoring engine: quantum vulnerability (NIST IR 8547: public-key
   algorithms deprecated after 2030, disallowed after 2035), key strength, data
   sensitivity, confidentiality horizon (harvest-now-decrypt-later), and
   replacement complexity. Same input, same output — reproducible by design.
3. **Dependency graph** (`harch_crypto/dependency.py`) — the system-level map:
   business systems → assets → algorithms, linked only by evidence-derived
   edges (asset register, SPKI key matches, issuer chains, TLS serving,
   algorithm usage). Computes deprecation-impact chains — "when RSA is
   deprecated after 2030, which business systems are exposed, through which
   paths" — with scores and deadlines taken verbatim from the existing risk
   results. Deterministic (schema `harch-crypto-dependency-graph/1.0`).
4. **Reporting** (`harch_crypto/report.py`) — a board-readable Markdown report
   and a machine-readable JSON (inventory, exposure summary, priority queue,
   dependencies, dependency chains, sequenced roadmap), plus a CBOM-flavoured
   export (`to_cbom`).

## Install and run

```bash
pip install .            # installs the `harch-crypto` CLI
harch-crypto version

# inventory an authorized scope (read-only)
harch-crypto scan --scope /path/to/authorized/dir --out inventory.json --cbom cbom.json

# one TLS endpoint you are authorized to assess
harch-crypto tls --host host.example.com --port 443 --out tls.json

# system-level dependency graph: business systems -> assets -> algorithms,
# with deprecation-impact chains (from a scan output, or --scope to scan now)
harch-crypto graph --inventory inventory.json --register assets_register.json --out graph.json

# full pass: inventory + prioritize + dependency graph + export, with the validated asset register
harch-crypto report --scope /path/to/authorized/dir \
    --register assets_register.json \
    --json report.json --markdown report.md --cbom cbom.json
```

No third-party Python dependencies. Requirements: Python 3.9+ and an `openssl`
binary (`ssh-keyscan` optional).

## Tests

```bash
python3 lab/selftest.py                  # full lab pipeline: fixtures -> scan -> live TLS -> risk -> graph -> reports (31 checks)
python3 -m unittest discover -s tests    # unit tests (engine + dependency graph + CLI)
```

The selftest generates its own fixtures (a lab root CA RSA-3072 signing the
leaf certificates RSA-1024/RSA-2048, ECDSA P-256, JWTs, JWK, source files,
asset register), scans them **and** a live ephemeral TLS server on localhost,
prioritizes, builds the dependency graph, exports the reports, and asserts the
expected results. Nothing generated is committed (`lab/out/` is gitignored);
the last run's evidence is kept in `qa/`.

## Methodology — summarized

- **Quantum-vulnerable public-key mechanisms** (RSA, EC, DH, Ed25519) score the
  base migration weight: NIST IR 8547 (final, 2026-10-27) deprecates them after
  **2030** at any key size and disallows them after **2035**.
- **Harvest-now-decrypt-later**: data whose confidentiality must outlive the
  deadline is exposed to collection *today* — the horizon raises the score.
- **Key strength, data sensitivity and replacement complexity** modulate the
  score with fixed, documented weights (`harch_crypto/risk.py`).
- **Post-quantum standards** (ML-KEM / ML-DSA / SLH-DSA, FIPS 203/204/205)
  score zero migration pressure — they are the migration targets.

Full methodology, ADRs and deployment runbooks: `HarchCorp/harch-crypto-docs`.

## Separation charter (research vs commerce)

- This engine **discovers and classifies**. It never attempts to break, stress
  or weaken any cryptographic mechanism. No factorization experiments, no
  attack tooling — theoretical research belongs to
  `HarchCorp/harch-crypto-lab` and is never presented as an operational
  capability.
- Laboratory experiments run in isolated environments, on data we generated
  (`lab/`), against systems we built. Nothing here touches third-party
  infrastructure.
- Commercial engagements (Post-Quantum Readiness Review — see
  `harchsecurity.tech`) describe what Harch delivers on the client's own
  infrastructure, under written authorization. This engine is a laboratory
  prototype, not a deployed product — the public pages say exactly that.

## Chantier 30 success criteria — honest status

| # | Criterion | State |
|---|---|---|
| 1 | Functioning inventory engine on lab infrastructure | done in lab (this repo, selftest 31/31) |
| 2 | Cryptographic dependency map | done — system-level dependency graph (v0.2.0): business systems → assets → algorithms with evidence-derived edges and deprecation-impact chains |
| 3 | Documented, reproducible risk engine | done (fixed weights, pure function, unit + determinism tests) |
| 4 | NIST-aligned methodology | documented (IR 8547, FIPS 203/204/205) |
| 5 | Prototype tested on lab infrastructure | selftest 31/31 + unit suite, CI on every push |
| 6 | Exportable report for a security officer | done (Markdown + JSON + CBOM) |
| 7 | Clearly-scoped, feasible commercial offer | scoped pilot on `harchsecurity.tech` (services / pqc-readiness) |

## Changelog

- **0.2.0 (2026-12-03)** — system-level dependency graph (criterion #2):
  new `harch_crypto/dependency.py` (nodes, five evidence-derived edge types,
  deprecation-impact chains), `graph` CLI subcommand, graph+chains keys in the
  report, graph evidence fields in the collectors, lab root CA fixture,
  selftest 18→31 checks, 14 new unit tests. Risk engine and all pre-existing
  scores unchanged.
- **0.1.0 (2026-12-03)** — first packaged release. Extracted from
  `HarchCorp/harch-security` (`cryptomap/` prototype v0, Chantier 30) into a
  dedicated repository with packaging, CLI, unit tests, lab selftest and CI.
  No functional change to the discovery collectors or the risk engine.

## License

Proprietary — (C) HarchCorp. All rights reserved.

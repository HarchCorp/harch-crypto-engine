# Changelog — Harch CryptoMap Engine

## 0.2.3 — 2026-12-06 (chantier 53: published public keys + SSH SPKI evidence)

Roadmap rank 10 fully closed (the two remaining sub-items: SPKI public-key
collection and SSH `serves` edges). **Additive**: the graph contract keeps
schema `harch-crypto-dependency-graph/1.0` — one new asset kind
(`public-key`), two key_match direction extensions, and `serves` edges can
now originate from SSH endpoints. Coordinated with harch-cryptomap (kinds
added to the TS parser; dataset refreshed from this tag; the pre-existing
TS KB parity gap — 7 missing entries — closed on that side).

- `harch_crypto/spki.py` (new) — pure-stdlib SubjectPublicKeyInfo plumbing:
  SSH wire format → SPKI DER (RFC 4251/4253/5656/8709; ssh-rsa, ssh-dss,
  ssh-ed25519, ecdsa-sha2-nistp256/384/521) and SPKI DER → published
  properties (algorithm OID, key size, curve). Every parse failure returns
  None — absence of evidence, never an invented fingerprint. The unit tests
  cross-check each supported type against openssl's own DER conversion of
  the same key material (two independent implementations must agree
  byte-for-byte).
- `harch_crypto/discovery.py` — the certfile collector inventories PUBLIC
  keys on disk (kind `public-key`): PEM SubjectPublicKeyInfo (openssl
  `-pubin`, properties read from the DER — no per-build text scraping) and
  OpenSSH one-line `.pub` files. Private-key probes now REQUIRE the
  `Private-Key:` header — `openssl rsa`/`ec`/`dsa` also read public PEMs
  and would mislabel them as private keys (latent defect, now structurally
  impossible). The SSH collector records each recognized host key's exact
  size and SPKI fingerprint from the wire format (finding 5 closed: the
  `serves` edge existed for TLS only while the docstring claimed TLS/SSH).
- `harch_crypto/dependency.py` — key_match connects certificate →
  public-key (the certificate publishes that key material) and public-key →
  private-key (the public half belongs to that private key), evidence
  `spki-sha256:<12>` as before; direction convention unchanged (toward the
  more sensitive object). `serves` needs no code change: ssh-host-key
  endpoints carry an SPKI fingerprint now, so an SSH endpoint serving key
  material present in an inventory certificate links to it.
- `harch_crypto/risk.py` — case-insensitive KB fallback in `classify`:
  `id-ecPublicKey`/`rsaEncryption` reached the KB only in exact case, and a
  bare public key carries no signature field to rescue it (an EC public key
  scored 0 "unknown" while its own certificate scored 56). No KB content
  change; zero score drift on pre-existing assets (their exact-case and
  signature hits resolve first).
- `lab/gen_fixtures.py` + demo dataset — three public-key fixtures: the
  portal key's OpenSSH-format public half (key_match chain cert → pub →
  priv on real SPKI evidence), the API certificate's EC public key as SPKI
  PEM, and a standalone Ed25519 deploy public half. assets=19 (was 16),
  quantum-vulnerable=16 (was 13), chains=10 (was 9).
- Versioning hygiene: `pyproject.toml` was still 0.2.0 — it now follows
  `ENGINE_VERSION` (0.2.3).
- Tests: 104 unit (was 87; +17: oracle vectors, malformed-input guards,
  collectors, graph triangle, serves-from-SSH, case-insensitive KB),
  selftest 34/34 (+3 checks).

## 0.2.2 — 2026-12-05 (chantier 49: crv-only JWK classification)

Coordinated with harch-cryptomap (TS KB mirrors the entries; dataset
refreshed from this tag — zero drift: the demo fixtures contain no
crv-only JWK). **Classification correctness only**: no schema change, no
score drift on the demo dataset.

- `harch_crypto/risk.py` — KB gains the JOSE/SEC2 curve names
  (`p-256`, `p-384`, `p-521`, `secp256r1`, `prime256v1`, `secp256k1`,
  `secp384r1`, `secp521r1`) as ec-family entries. A JWK with `crv` but no
  `alg` is captured with the curve name as its algorithm
  (`discovery.py` JOSE collector) — it used to fall to "unknown" and score
  0, despite being a quantum-vulnerable public-key mechanism (finding 4).
  With no key_size captured, no weak-key claim is made; the family, qv
  flag and 2030 deadline now apply.
- Tests: 87 unit (+1 curve-name vector covering all eight names).

## 0.2.1 — 2026-12-05 (chantier 46: reproducible output + dataset sync CI)

Coordinated release with harch-cryptomap (dataset refreshed from this tag;
TS port mirrors the tie-break). **No schema change**: same
`harch-crypto-dependency-graph/1.0`, same report keys, zero score drift —
the queue and the inventory array are now canonically ORDERED instead of
filesystem-ordered. Scores, reasons, node/edge sets and chains are
unchanged; only the position of tied items and of the assets array moves.

- `harch_crypto/risk.py` — deterministic queue: equal scores now break by
  `(location, id)` instead of keeping input order. Python's stable sort
  silently preserved the filesystem walk order across tie groups, so
  ranks 9/11 of the demo report could swap between machines — a
  "reproducible risk engine" must not depend on dirent order. `_tiebreak`
  is mirrored in harch-cryptomap `src/lib/risk.ts` (parity re-verified).
- `harch_crypto/discovery.py` — `scan()` (and `export_demo.py`) return
  assets under a canonical order `(location, kind, algorithm, key_size,
  id)`; the inventory.json / CBOM arrays are environment-independent and
  diffable.
- `lab/check_sync.py` (new) — machine check that a fresh export reproduces
  the dataset committed in harch-cryptomap `data/lab/`, modulo the declared
  per-run noise (`generated_at`, `expires`, `spki_sha256`, `spki-sha256:`
  evidence prefixes). Exit 0 sync / 1 divergence / 2 unreadable / 3 engine
  version pin mismatch. Replaces the manual PROVENANCE convention
  (roadmap rank 5).
- CI — new `dataset-sync` job: clones harch-cryptomap (public), runs a
  fresh export, runs the sync check; a version-pin mismatch (exit 3) is a
  notice, not a failure — the refresh is expected while a bump travels
  between repos.
- Tests: 86 unit tests (tie-break vectors, canonical order vectors,
  check_sync comparator suite).

## Unreleased — 2026-12-05 (on top of 0.2.0)

- `harch_crypto/risk.py` — classification alignment (coordinated with
  harch-cryptomap, roadmap rank 4): parameterized PQC names now resolve to
  their family — `ml-kem-768` → ml-kem, `ml-dsa-65` → ml-dsa, and
  `slh-dsa-sha2-256s` → slh-dsa via a new `slh-dsa` prefix — instead of
  falling to "unknown" (the bare `ml-` prefix key never existed in the KB).
  Identical change in harch-cryptomap `src/lib/risk.ts` + parity vectors on
  both sides. Zero score drift: the demo dataset contains no parameterized
  names (fresh export verified identical to the committed cryptomap dataset
  modulo per-run fixture noise: expires, SPKI fingerprints, tie order,
  generated_at). Hybrid TLS group names (X25519MLKEM768) stay unclassified —
  that is a transport-layer decision, not a KB family. +2 unit tests (64).

## Unreleased — 2026-12-04 (on top of 0.2.0)

Correctness and CLI robustness fixes. **No output format change of any
kind**: same schema `harch-crypto-dependency-graph/1.0`, same report keys,
and zero score drift — the full demo dataset (report.json / graph.json /
inventory.json / cbom.json / report.md) was re-exported and verified
byte-identical to the 0.2.0 baseline modulo per-run fixture regeneration
(fresh keys -> fresh SPKI fingerprints/expiry, ephemeral TLS port) and
`generated_at`. The engine version string intentionally stays `0.2.0` so
the report `engine` metadata consumed by the harch-cryptomap parity tests
does not move; bump it in a coordinated release if needed.

- `harch_crypto/risk.py` — scoring correctness:
  - `W_SHA1` is documented as "SHA-1 anywhere in a signature path", but an
    X.509 certificate actually SIGNED with `sha1WithRSAEncryption` scored
    86 in 0.2.0 (no SHA-1 weight — `classify()` maps it to the quantum-scored
    rsa family). It now carries the documented +30 (116 in the audit probe).
    No pre-existing score moved: the lab fixtures / demo dataset contain no
    SHA-1-signed certificate and the selftest's v0.1.0 score baseline stays
    green.
  - MD5 in a signature path (`md5WithRSAEncryption` certificates — openssl
    still signs them) now adds `W_BROKEN` ("classically broken"); MD5 was
    entirely absent from the knowledge base.
  - New KB families: `md5` (broken), `dsa`/`ssh-dss` (quantum-vulnerable,
    min 2048 — a DSA-1024 key is now flagged weak instead of passing as
    "ec"), `x25519`/`x448`/`ed448` (quantum-vulnerable).
- `harch_crypto/discovery.py` — collection correctness:
  - Since openssl 3.x, `openssl ec` parses ANY key type, so Ed25519/X25519/
    DSA private-key files were mislabelled `algorithm="ec"` (and a DSA-1024
    key escaped the weak-key check entirely). The EC branch now requires
    real EC evidence (curve OID / NIST curve); a new DSA branch and a
    generic `openssl pkey` branch (named headers: ED25519, X25519, ...)
    collect the rest with their true algorithm.
  - `norm_dn`: openssl 1.1.x/LibreSSL 'compat' slash-separated DNs
    (`/CN=ca/O=org`) now normalize equal to the modern one-line form —
    same class of fragility as the 0.2.0 padded-vs-compact fix, found by
    the same audit.
  - `JWK_RE`: compact (space-free) JWK JSON captured garbage past the
    value's closing quote (`ES256","x":"a"...` — the value class now
    excludes quotes/whitespace); spaced JSON captures unchanged.
  - MD5 references in source code are now collected (pattern + KB family).
- `harch_crypto/dependency.py` — `validate_graph` crashed with `TypeError`
  on a node without an id (and could on chains with missing fields) — it
  now reports the violation instead of crashing.
- `harch_crypto/cli.py` — graceful user-input errors (exit 2, one-line
  message, no traceback): nonexistent `--scope` paths (previously a silent
  "0 assets" inventory), missing/malformed `--inventory` JSON (a bare
  asset list is now accepted — it used to crash with `AttributeError`),
  missing/malformed/mistyped `--register` (a non-integer sensitivity used
  to traceback inside `risk.score()`). New stderr warning when register
  keys match no inventoried asset — the silent relative-vs-absolute path
  trap that produced graphs with 0 chains. Success paths return an
  explicit 0.
- Tests: 38 -> 62 unit tests — score branches (SHA-1/MD5 signature path,
  horizon-exceeds-deadline), DN compat format, key-type collection on
  openssl-generated Ed25519/X25519/DSA/EC/RSA keys, JWK compact JSON,
  CLI failure modes (`tests/test_cli.py`), and `validate_graph` contract
  rejections. Selftest 31/31 unchanged.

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

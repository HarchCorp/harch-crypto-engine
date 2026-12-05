# CRYPTO ENGINE STATE

## Status

Healthy — clean on `main`; **104/104 unit tests**, selftest 34/34, demo dataset refreshed from the released tag; tags `v0.1.0`/`v0.2.0`/`v0.2.1`/`v0.2.2`/**`v0.2.3`** published (signed) + GitHub releases live; dataset sync machine-enforced with harch-cryptomap on both sides (chantier 46). **2026-12-05 (chantier 49): crv-only JWK names classify onto the ec family. 2026-12-06 (chantier 53): published public keys enter the inventory (new `public-key` kind: PEM SPKI + OpenSSH .pub) and SSH host keys carry exact size + SPKI fingerprint from the wire — `serves` edges can now originate from SSH; roadmap rank 10 fully closed; `pyproject.toml` versioning defect fixed (was still 0.2.0).** Last updated 2026-12-06.

## What the project is

`harch-crypto-engine` (v0.2.3) is the Cryptographic Intelligence engine of the
HarchCorp ecosystem: a **stdlib-only** Python library + `harch-crypto` CLI
(zero third-party dependencies — a security property, preserved) that (1)
discovers cryptographic assets (X.509 certs/keys via `openssl`, live TLS via
stdlib `ssl`, SSH host keys, JOSE artefacts, source references, **published
public keys — PEM SPKI and OpenSSH-format `.pub` lines — via
`harch_crypto/spki.py` since v0.2.3**), (2) scores
post-quantum migration risk against NIST IR 8547 (public-key deprecation
after 2030, disallowance after 2035) with fixed documented weights, (3)
builds a system dependency graph (schema `harch-crypto-dependency-graph/1.0`,
5 evidence-derived edge types, deprecation-impact chains), and (4) exports
Markdown/JSON/CBOM reports. **The `harch-cryptomap` application (another
repo) consumes `report.json`/`graph.json` through the frozen 1.0 contract and
runs parity tests — no output schema change is allowed without coordination.**

## Architecture map

- `harch_crypto/discovery.py` — collectors + `norm_dn` DN normalization + SPKI
  SHA-256 fingerprints (openssl subprocess, read-only) + `to_cbom`. The
  certfile collector also collects PUBLIC keys (kind `public-key`) and the SSH
  collector derives exact sizes + SPKI fingerprints from the wire format.
- `harch_crypto/spki.py` (v0.2.3) — SSH wire format → SPKI DER (RFC
  4251/4253/5656/8709; ssh-rsa, ssh-dss, ssh-ed25519, ecdsa-sha2-nistp*) and
  SPKI DER → published properties; every parse failure returns None (never an
  invented fingerprint); oracle-tested against openssl byte-for-byte.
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
  `lab/check_sync.py` — dataset-sync comparator (per-run noise declared,
  exit 0/1/2/3) used by both repos' CI.
- `tests/` — 87 unit tests (engine, dependency graph, CLI, check_sync).
- `.github/workflows/ci.yml` — ubuntu-24.04, Python 3.9–3.12: `pip install .`
  → `python3 -m unittest discover -s tests -v` → `python3 lab/selftest.py` →
  CLI smoke; plus the cross-repo `dataset-sync` job (clone harch-cryptomap,
  fresh export, check_sync; exit 3 → notice).

Pipeline: fixtures → `scan` (discovery) → `prioritize` (risk) →
`build_graph` + `analyze_chains` → exports (report.json/graph.json/CBOM/MD).

## What works

- Full unit suite **86/86** (`python3 -m unittest discover -s tests`).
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

## Work completed this session (2026-12-05, chantier 49 — crv-only JWK classification)

1. **KB curve entries**: the JOSE collector captures a JWK's `crv` as the
   asset `algorithm` when `alg` is absent — `p-256`/`secp256r1`/… fell to
   "unknown" and scored 0, despite being quantum-vulnerable public-key
   mechanisms. Eight curve names now map onto the ec family (finding 4
   closed). Mirrored in harch-cryptomap `src/lib/risk.ts` (KB + vectors,
   41/41). Released as **v0.2.2** (tag signed, GitHub release); dataset
   refreshed from the tag — **zero drift** (no crv-only JWK in the demo
   fixtures; check_sync exit 0, parity 41/41).

## Work completed in the previous session (2026-12-05, chantier 46 — roadmap rank 5)

1. **Determinism defects found and fixed** (they made any sync check
   impossible — the export was environment-dependent):
   - `risk.py _tiebreak`: equal scores kept input (= filesystem walk)
   order — demo ranks 9/11 swapped between machines. Queue is now totally
   ordered by (score desc, location, id).
   - `discovery.canonical_order`: `scan()` and the demo export now emit the
   inventory under (location, kind, algorithm, key_size, id) — independent
   of dirent order. Verified cross-environment: two fresh working copies on
   different paths produce identical exports modulo declared noise.
2. **`lab/check_sync.py`** — the machine replacement of the manual
   PROVENANCE convention: fresh export vs committed dataset, noise-normalized
   (generated_at, expires, spki_sha256, spki-sha256 evidence), version-pin
   aware (exit 3). 16 unit tests over the comparator.
3. **CI `dataset-sync` job** on both repos (engine side: clone cryptomap,
   export, check, exit-3-as-notice; cryptomap side: pin from the dataset's
   own `engine` field, clone the engine tag, export, check).
4. **v0.2.1 coordinated release**: version bump + CHANGELOG + tag + GitHub
   release; harch-cryptomap dataset refreshed from this tag and TS port
   mirrors `_tiebreak` (their suite re-run green).
5. This state file updated. Evidence: `qa/selftest.json` (31/31), fresh
   exports compared pairwise (exit 0) and cross-copy (exit 0).

## Work completed in the previous session (2026-12-05)

1. Release hygiene (roadmap rank 2): re-ran the full suite green (62/62
   unit, 31/31 selftest), then created, GPG-signed and pushed the annotated
   tags `v0.1.0` (at `ebd6671`) and `v0.2.0` (at `41c80de`), and published
   the GitHub releases for both (notes sourced from the CHANGELOG, including
   the explicit statement that the version string intentionally stays 0.2.0
   until the next coordinated bump). `git tag -v` → "Good signature from
   Vitalcheffe" on both. A `0.2.1` bump remains coordinated with
   harch-cryptomap's parity tests (unchanged plan).
2. **Classification alignment (roadmap rank 4, coordinated with
   harch-cryptomap)**: parameterized PQC names resolve to their family
   (`ml-kem-768` → ml-kem, `ml-dsa-65` → ml-dsa, `slh-dsa-sha2-256s` →
   slh-dsa via the new `slh-dsa` prefix) instead of "unknown" — the bare
   `ml-` prefix key never existed in the KB. Identical change in cryptomap's
   `src/lib/risk.ts`, vectors on both sides. Verified: 64/64 unit tests,
   selftest 31/31, fresh `lab/export_demo.py` **identical to cryptomap's
   committed dataset modulo per-run noise** (expires, SPKI, tie order,
   generated_at — comparison normalized and deterministic). Cryptomap: 37/37
   vitest, tsc clean, eslint clean.
3. This state file updated.

## Work completed in the previous session (2026-12-04)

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

## Tests & verification (commands + results) — chantier 53 session (2026-12-06)

- `python3 -m unittest discover -s tests` → **Ran 104 tests … OK** (87 + 17:
  oracle vectors per supported SSH key type, malformed-input guards,
  collectors, graph triangle, serves-from-SSH, case-insensitive KB).
- Oracle standard: every `spki.from_ssh_wire` fingerprint must equal
  `openssl pkey -pubin -outform DER`'s SHA-256 of the same key — two
  independent implementations agreeing byte-for-byte.
- `python3 lab/selftest.py` → **34/34 checks passed** (31 + 3: key_match
  triangle on real SPKI evidence, deploy key classified, EC public key
  classified via the case-insensitive fallback); `qa/selftest.json`
  rewritten; **stderr now empty** (finding 6 closed).
- `python3 lab/export_demo.py` → exit 0; `assets=19 quantum-vulnerable=16
  weak-keys=2 already-pqc=1`; `nodes=39 edges=43 chains=10`.
- Dataset refresh to harch-cryptomap: `bash scripts/refresh_demo.sh` → vitest
  **44/44 on the refreshed dataset** (parity incl. the three public-key
  assets); dataset pins `harch-crypto-engine/0.2.3`.
- `git tag -v v0.2.3` → Good signature from Vitalcheffe; GitHub release
  published (API) at
  https://github.com/HarchCorp/harch-crypto-engine/releases/tag/v0.2.3.
- `git push origin main v0.2.3` → da3f4f9..3c9c26f.

## Previous session evidence (chantier 49, 2026-12-05)

- `python3 -m unittest discover -s tests` → Ran 87 tests … OK.
- `python3 lab/selftest.py` → 31/31 checks passed.
- `python3 lab/export_demo.py` → exit 0; assets=16 quantum-vulnerable=13
  weak-keys=2 already-pqc=1; nodes=34 edges=33 chains=9.
- `python3 lab/check_sync.py <fresh> <fresh>` → exit 0 across independent
  copies on different paths (cross-environment determinism evidence).
- `git tag -v v0.2.1` → Good signature from Vitalcheffe.
- Parity: `/home/z/my-project/scripts/agent3_parity.py` → IDENTICAL
  report.json/graph.json/inventory.json/cbom.json/register.json/report.md vs
  the pre-change baseline (mod per-run fixture noise).
- Audit probes: `/home/z/my-project/scripts/agent3_audit.py` — all 5 failure
  modes now produce clean errors/exit codes (was: 2 crashes, 2 silent
  successes).
- `git push origin main` → 41c80de..7f12401; `git log --show-signature -1` →
  Good signature (EDDSA key 68A077D4…).

## Findings not yet fixed (ranked)

1. ~~No git tags/releases exist~~ **DONE**: `v0.1.0`, `v0.2.0`, `v0.2.1` tagged (signed) and released on GitHub.
2. ~~Engine version coordination~~ **DONE (v0.2.1, chantier 46)**: dataset refreshed + TS port tie-break mirrored + parity green.
3. ~~Public-key PEM files (SPKI) are not inventoried~~ **DONE (chantier 53,
   v0.2.3)**: kind `public-key` — PEM SubjectPublicKeyInfo (openssl `-pubin`,
   properties read from the DER by `spki.py`) AND OpenSSH one-line `.pub`
   files (wire format). Private-key probes now require the `Private-Key:`
   header (rsa/ec/dsa also read public PEMs and would mislabel them).
4. ~~JWKs with `crv` but no `alg`~~ **DONE (chantier 49, v0.2.2)**: curve names are ec-family KB entries on both sides.
5. **SSH host keys carry no SPKI** (`ssh-keyscan` output), so the `serves`
   edge can never originate from an SSH endpoint; docstring in
   `dependency.py` mentions TLS/SSH for `serves`. Minor doc/impl mismatch.
   → **DONE (chantier 53, v0.2.3)**: `spki.py` parses the wire format; each
   recognized key carries exact size + SPKI SHA-256; `serves` from SSH is
   real (oracle-tested); unknown types stay fingerprint-less by design.
6. ~~`export_demo.py`/`selftest.py` ephemeral TLS servers print a
   `BrokenPipeError` traceback to stderr~~ **DONE (chantier 53)**: both lab
   servers use a `_QuietHTTPServer` whose `handle_error` treats the probe's
   post-handshake disconnect as normal exit; stderr is empty on both runs.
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

1. ~~Tag v0.2.0/v0.1.0~~ done (2026-12-05); v0.2.1/v0.2.2/v0.2.3 coordinated
   releases shipped (2026-12-05/06).
2. ~~Composite classification alignment (roadmap rank 4)~~ done (2026-12-05).
3. ~~Public-key (SPKI) collection~~ **DONE (chantier 53, v0.2.3)** — product
   decision taken as design-owner (precedent: chantier 51): published
   public keys are inventoried evidence, not a new product surface; the
   graph-contract extension is additive and recorded in harch-crypto-docs
   ADR-E007; coordinated dataset refresh shipped in the same window.
4. ~~SPKI evidence for SSH endpoints~~ **DONE (chantier 53, v0.2.3)** —
   `serves` edges from SSH are real and oracle-tested.
5. ~~Silence the lab TLS server's BrokenPipe noise~~ **DONE (chantier 53)** —
   `_QuietHTTPServer` in both lab tools; verified empty stderr.
6. Optional: extend `_not_after_epoch` with a locale-independent month map.
7. MD2/MD4 KB entries — only if ever observed in the field.

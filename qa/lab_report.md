# Cryptographic inventory and post-quantum exposure — lab report

_harch-crypto-engine v0.2.1 — defensive discovery. This document is generated from a scoped inventory; it contains no claim about breaking, stressing or weakening any cryptographic mechanism._

**Generated:** 2026-12-04 20:05 UTC  
**Scope:** laboratory fixtures  
**Method:** NIST IR 8547 timeline (deprecation after 2030, disallowance after 2035); priorities computed by the documented, reproducible risk engine.

## 1. Executive summary

| Metric | Value |
|---|---|
| Cryptographic assets inventoried | 16 |
| Quantum-vulnerable mechanisms (Shor) | 13 |
| Keys below accepted minimum | 2 |
| Already post-quantum | 1 |

The estate depends on public-key mechanisms that NIST IR 8547 deprecates after 2030 and disallows after 2035. Data whose confidentiality must outlive those dates is exposed to harvest-now-decrypt-later collection today. The priorities below sequence the replacement work.

## 2. Inventory

| # | Kind | Algorithm | Key size | Location |
|---|---|---|---|---|
| 1 | certificate | rsaEncryption | 1024 | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/certs/lega` |
| 2 | certificate | rsaEncryption | 3072 | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/certs/ca_r` |
| 3 | private-key | rsa | 1024 | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/certs/lega` |
| 4 | source-reference | rsa | — | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/src/paymen` |
| 5 | source-reference | rsa | — | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/src/legacy` |
| 6 | certificate | rsaEncryption | 2048 | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/certs/port` |
| 7 | source-reference | sha1 | — | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/src/legacy` |
| 8 | jwt | RS256 | — | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/tokens/ses` |
| 9 | private-key | ec | 256 | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/certs/api_` |
| 10 | private-key | rsa | 3072 | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/certs/ca_r` |
| 11 | private-key | rsa | 2048 | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/certs/port` |
| 12 | jwk | ES256 | — | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/tokens/key` |
| 13 | tls-endpoint | rsaEncryption | 2048 | `127.0.0.1:44727` |
| 14 | certificate | id-ecPublicKey | 256 | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/certs/api_` |
| 15 | jwt | HS256 | — | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/tokens/leg` |
| 16 | source-reference | ml-kem | — | `/home/z/my-project/harch/harch-crypto-engine/lab/out/fixtures/src/pqc_pi` |

## 3. Priority queue

Score and deadline are computed by the documented risk engine (weights fixed in `harch_crypto/risk.py`; same input, same output).

| Rank | Score | Deadline | Asset | Why |
|---|---|---|---|---|
| 1 | 132 | 2030 | rsaEncryption `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 2 | 107 | 2030 | rsaEncryption `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 3 | 106 | 2030 | rsa `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 4 | 103 | 2030 | rsa `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 5 | 96 | 2030 | rsa `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 6 | 86 | 2030 | rsaEncryption `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 7 | 86 | 2030 | sha1 `/home/z/my-project/harch/harch-crypto-engine/lab` | SHA-1 in the signature path — disallowed after 2030 (NIST IR 8547) |
| 8 | 86 | 2030 | RS256 `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 9 | 81 | 2030 | ec `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 10 | 81 | 2030 | rsa `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 11 | 81 | 2030 | rsa `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 12 | 81 | 2030 | ES256 `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 13 | 81 | 2030 | rsaEncryption `127.0.0.1:44727` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 14 | 56 | 2030 | id-ecPublicKey `/home/z/my-project/harch/harch-crypto-engine/lab` | quantum-vulnerable public-key mechanism (Shor) — deprecated after 2030, disallowed after 2 |
| 15 | 20 | 2035 | HS256 `/home/z/my-project/harch/harch-crypto-engine/lab` | replacement complexity tier 2/3 — longer work starts earlier |
| 16 | 0 | — | ml-kem `/home/z/my-project/harch/harch-crypto-engine/lab` | post-quantum standard (FIPS 203/204/205) — no migration needed |

## 4. Dependencies

Each mechanism is tied to the data it protects and that data's confidentiality horizon, as validated in the asset register.

| Location | Protects | Sensitivity | Horizon |
|---|---|---|---|
| `/home/z/my-project/harch/harch-crypto-engine/lab/out/fix` | legacy cardholder data flows | 5/5 | 2036 |
| `/home/z/my-project/harch/harch-crypto-engine/lab/out/fix` | lab root of trust | 5/5 | 2036 |
| `/home/z/my-project/harch/harch-crypto-engine/lab/out/fix` | payment service key material | 5/5 | 2036 |
| `/home/z/my-project/harch/harch-crypto-engine/lab/out/fix` | legacy gateway sessions | 4/5 | 2033 |
| `/home/z/my-project/harch/harch-crypto-engine/lab/out/fix` | customer portal sessions | 3/5 | 2032 |
| `/home/z/my-project/harch/harch-crypto-engine/lab/out/fix` | legacy gateway sessions | 4/5 | 2033 |
| `/home/z/my-project/harch/harch-crypto-engine/lab/out/fix` | portal session tokens | 3/5 | 2031 |
| `/home/z/my-project/harch/harch-crypto-engine/lab/out/fix` | internal API authentication | 2/5 | 2029 |
| `/home/z/my-project/harch/harch-crypto-engine/lab/out/fix` | legacy mobile sessions | 2/5 | 2028 |
| `/home/z/my-project/harch/harch-crypto-engine/lab/out/fix` | pqc pilot channel | 5/5 | 2040 |

## 5. Sequenced roadmap

- **Now – 6 months.** Replace broken mechanisms and undersized keys; freeze new deployments of quantum-vulnerable mechanisms for long-horizon data.
- **6 – 18 months.** Pilot hybrid key establishment (ML-KEM per FIPS 203) on the highest-sensitivity flows; build crypto agility into the two most complex dependencies.
- **18 – 36 months.** Migrate remaining quantum-vulnerable mechanisms ahead of the 2030 deprecation; verify against the 2031 federal signature deadline where applicable.

## 6. Dependency chains

When NIST IR 8547 deprecates quantum-vulnerable public-key mechanisms after 2030, these business systems are exposed through the paths below. Scores, deadlines and reasons come from the risk engine's existing results for the terminal asset of each chain.

| System | Exposure path | Score | Deadline | Paths |
|---|---|---|---|---|
| legacy cardholder data flows | legacy cardholder data flows → CN=legacy-payment.lab.harch → RSA 1024 | 132 | 2030 | 2 |
| customer portal sessions | customer portal sessions → CN=portal.lab.harch → CN=lab-root-ca.harch → RSA 3072 | 107 | 2030 | 2 |
| lab root of trust | lab root of trust → CN=lab-root-ca.harch → RSA 3072 | 107 | 2030 | 2 |
| legacy cardholder data flows | legacy cardholder data flows → CN=legacy-payment.lab.harch → CN=lab-root-ca.harch → RSA 3072 | 107 | 2030 | 2 |
| payment service key material | payment service key material → payments_service.py → RSA | 103 | 2030 | 1 |
| legacy gateway sessions | legacy gateway sessions → legacy_gateway.js → RSA | 96 | 2030 | 1 |
| customer portal sessions | customer portal sessions → CN=portal.lab.harch → RSA 2048 | 86 | 2030 | 2 |
| portal session tokens | portal session tokens → session_rs256.json → RSA | 86 | 2030 | 1 |
| internal API authentication | internal API authentication → CN=api.lab.harch → api_ecdsa_p256.key → EC 256 | 81 | 2030 | 2 |

_Laboratory report from the Harch Cryptographic Intelligence branch. The prototype runs on laboratory infrastructure only; commercial engagements run under written authorization on a scope defined with the client._

# `@syzygy-pqc/aml-sanctions-verify` (`v1.1.0`)

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Faml-sanctions-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/aml-sanctions-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aml-sanctions-verify&cliff=eic-aml-genius-jan&sku=syz-finint-tax-sandbox-mo)
<!-- SYZYGY_W87_BADGES_END -->

**`€0 Forever` Apache-2.0 Offline Verifier CLI & ESM SDK** (`1` vetted runtime dependency: `@noble/post-quantum@^0.8.0` for real portable NIST FIPS 204 `ML-DSA-87` + FIPS 205 `SLH-DSA-SHAKE-256s` cryptographic verification across Node `>= 22.0.0`).

Maintained jointly by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity · 100% EU ITAR-Free) and **Syzygy Defense, Inc.** (United States · Independent Standalone US Entity · Zero FOCI).

## Highlights (`v1.1.0` Hardened Release)
- **Real Portable Post-Quantum Verification (`deps=1: @noble/post-quantum@^0.8.0`):** `AML-027` performs genuine cryptographic `ml_dsa87.verify()` (`4,627 B` sig / `2,592 B` pk), `SHA3-512` Merkle path verification (`verifySha3MerklePath`), and `slh_dsa_shake_256s.verify()` (`29,792 B` sig / `64 B` pk) — zero self-declared integer passes.
- **Strict Fail-Closed Engine (`0/30` passes on `{}`):** Every module fails closed when required sections are missing.
- **XXE-Hardened Native XML Parsers:** Real zero-dep XML parser (`parseIso20022Pacs008Xml` & `parseGoAmlOrFinCenXml`) rejecting `<!DOCTYPE`/`<!ENTITY` XXE payloads, malformed/unclosed XML, and enforcing optional `<UltmtDbtr>`/`<UltmtCdtr>` per SWIFT CBPR+ `pacs.008.001.08`.
- **Recursive Key + Value Privacy & Firewall Scanners:** `AML-023` (`31 U.S.C. §5318(g)(2)` anti-tipping-off) and `AML-025` (`26 U.S.C. §6103` / `OECD MAAC Art. 22` / `EU DAC Art. 16`) recursively inspect **both JSON property keys AND every string value** for SAR/BSA/goAML disclosures, IBANs, SSNs, BSNs, passports, and tax returns.
- **30 Deterministic Statutory, Math & Physics Rules (`AML-001`..`AML-030`):**
  - **Module A (`AML-001`..`AML-005`):** Full Latin + Greek + Cyrillic + Arabic transliteration & homoglyph folding, Merkle-Delta `CST` binding, mandatory SHA-256 + non-empty UTF-8 byte-span adverse media (`AMLR Art. 76(3)` + *Darashev*), EU Blocking Statute `Reg (EC) No 2271/96`, and honest ROC/PR Pareto (`V8`).
  - **Module B (`AML-006`..`AML-010`):** ISO 20022 `pacs.008` XML/JSON & ISO 17442 LEI Mod-97, wire-stripping & OWASP `ASI01` prompt-injection guard, SEPA Instant `Reg (EU) 2024/886` `<10 s` / Hawkes burst gate, pure-FHE V1 veto, and **EU TFR `Reg (EU) 2023/1113` Art. 14(1)** zero-threshold crypto originator ID/address + VASP LEI + structured self-hosted wallet ownership proof.
  - **Module C (`AML-011`..`AML-015`):** Conservation-enforced cyclic Leontief solver (row/col sum `<= 1.0`, Gershgorin + residual `<= 1e-12`), 4-regime comparator strictly distinguishing **US OFAC `>= 50%`** vs **EU General & UK OFSI `> 50%`**, overflow-safe log-gamma Shapley–Shubik (`n > 170` safe), 4-tier non-blind PEP decay, and `OCDS`/EU `TED` cartel radar.
  - **Module D (`AML-016`..`AML-020`):** TBML `ISO 6346` Mod-11 & `Z_MAD`, CHPL 50-code & EU `Art. 12g`, IMO Mod-10 + Archimedes Dark-STS & GNSS spoof vs. ambient EW separator, intent-solver `orderId` isolation, and silica-fiber RTT ($c_{\text{fiber}} = 204.22\text{ km/ms}$) + BaaS FBO conservation.
  - **Module E (`AML-021`..`AML-025`):** Lawful PET federation (`EU AMLR Art. 75` / `§314(b)` / `ECCTA s. 189`), `GDPR Art. 22` HITL sign-off, recursive value `§5318(g)(2)` vault isolation, bounded 2-hop explainability, and `§6103` judicial-order firewall.
  - **Module F (`AML-026`..`AML-030`):** Real `goAML 5.x` / FinCEN XML + `SHA-512 || SHA3-512`, real `@noble/post-quantum` `ML-DSA-87` + Merkle + `SLH-DSA-SHAKE-256s` (`V5`), `ML-KEM-1024` (`1,568 B`) + `AES-256-GCM` envelope checks, deterministic `SHA3-512` Goldilocks FRI STARK receipt commitment verification *(honest receipt-commitment scope; full AIR STARK proving executes out-of-band)*, and `Aegis` volatile-PUF HSM bounds.
- **Strict Standardized Outputs:** Valid **OASIS SARIF 2.1.0** (`invocations` + `ruleIndex`) and **bundle-driven OWASP CycloneDX 1.6 CBOM** (`bom-1.6.schema.json` compliant).

## Installation & Quickstart (`yarn` Only)

```bash
yarn add @syzygy-pqc/aml-sanctions-verify
yarn syzygy-aml-verify selftest
yarn syzygy-aml-verify rules
yarn syzygy-aml-verify audit \
  --bundle ./bundle.json \
  --profile all \
  --sarif ./reports/aml-audit.sarif \
  --cbom ./reports/aml-cbom.cdx.json \
  --strict
```

## Exit Codes
- `0` — `COMPLIANT_VERIFIED`
- `2` — `NONCOMPLIANT_VETO_TRIGGERED` (critical/high breach, or warning under `--strict`)
- `3` — `ADVISORY_WARNINGS` (warnings only without `--strict`)
- `64` — `CLI_USAGE_ERROR`

## License
Apache License 2.0 — **`€0 Forever`** (`LICENSE`, `NOTICE`).

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF 2.1.0 / CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/aml-sanctions-verify` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €399/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aml-sanctions-verify&cliff=eic-aml-genius-jan&sku=syz-finint-tax-sandbox-mo) |
| **Enterprise Suite (`SYZ-SANCTIONS-SCREEN Enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aml-sanctions-verify&cliff=eic-aml-genius-jan&sku=syz-finint-tax-sandbox-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/aml-sanctions-merkle-screen`) | **Micro-metered** | [`aml-sanctions-merkle-screen`](https://syzygy-pqc.eu/api/x402/invoke/aml-sanctions-merkle-screen) |

- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->

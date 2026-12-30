# `@syzygy-pqc/aml-sanctions-verify` (`v1.0.0`)

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Faml-sanctions-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/aml-sanctions-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aml-sanctions-verify&cliff=eic-aml-genius-jan&sku=syz-finint-tax-sandbox-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Zero-dependency, `€0 Forever` Apache-2.0 Offline Verifier CLI & ESM SDK** for Anti-Money Laundering (AML), Sanctions Screening, Cyclic UBO 50%-Rule Ownership Algebra, TBML/Maritime Physics, Cross-Bank PETs, and Court-Admissible Dual-PQC `goAML 5.x` / FinCEN SAR Bundles.

Maintained jointly by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity · 100% EU ITAR-Free) and **Syzygy Defense, Inc.** (United States · Independent Standalone US Entity · Zero FOCI).

## Highlights
- **`0` External Runtime Dependencies:** Runs purely on Node.js `>=18` built-ins (`node:crypto`, `node:fs`) — auditable offline by judges, prosecutors, EU AMLA / OCC / Fed examiners, and bank MRM validators.
- **`30` Deterministic Statutory & Cryptographic Rules (`AML-001`..`AML-030`):**
  - **Module A (`AML-001`..`AML-005`):** Cross-script homoglyph/transliteration exact matching (`0.000%` FN), Merkle-Delta `CST` whitelist invalidation (defeating stale-whitelist bypasses), `AMLR Art. 76(3)` byte-offset extractive adverse media + *Darashev* acquittal supersession, EU Blocking Statute `Reg (EC) No 2271/96` guard, and honest ROC/PR Pareto verification (`V8`).
  - **Module B (`AML-006`..`AML-010`):** ISO 20022 `pacs.008` CBPR+ structured addresses & ISO 17442 LEI Mod-97, wire-stripping & OWASP `ASI01` prompt-injection detection, SEPA Instant `Reg (EU) 2024/886` `<10 s` / Hawkes burst verification, pure-FHE real-time payment rail veto (`V1`), and EU TFR `Reg (EU) 2023/1113` `IVMS101` Travel Rule validation.
  - **Module C (`AML-011`..`AML-015`):** Exact cyclic Leontief solver $Y = D(I - C)^{-1}$ (residual `<= 1e-12`), 4-regime OFAC/EU-19th/UK-OFSI/BIS 50%-rule comparator, dual-class voting & exact Shapley–Shubik power index + trust protectors, non-blind 4-tier kleptocrat PEP decay, and `OCDS` / EU `TED` (`€140k`/`€216k`/`€5.404M`) split-threshold procurement cartel verification.
  - **Module D (`AML-016`..`AML-020`):** TBML `ISO 6346` Mod-11 container check-digits & `ISO 668/1496` mass conservation + `Z_MAD` price bands, CHPL 50-code & EU `Art. 12g` No-Russia Clause checks, IMO 7-digit check-digits + Archimedes Dark-STS & GNSS crop-circle vs. ambient EW separator, cross-chain intent-solver `orderId` isolation + honest ZK-mixer EDD escalation, and silica-fiber RTT ($c_{\text{fiber}} = 204.22\text{ km/ms}$) + BaaS FBO nesting conservation.
  - **Module E (`AML-021`..`AML-025`):** Lawful `EU AMLR Art. 75` / `§314(b)` / `ECCTA s. 189` PET gateway & hardened TEE (`vmplSplit` + `singleCcxPinned`, `0` innocent PII), `GDPR Art. 22` mandatory HITL sign-off, `31 U.S.C. §5318(g)(2)` anti-tipping-off vault isolation, `PGExplainer`/`SubgraphX` bounded 2-hop (`<=220` edges) MRM/EU AI Act compliance, and hard Division `#19 ↔ #20` `26 U.S.C. §6103(i)(1)` / `OECD MAAC Art. 22` / `EU DAC Art. 16` tax-secrecy judicial-order firewall.
  - **Module F (`AML-026`..`AML-030`):** `goAML 5.x` / FinCEN XML schema & `SHA-512 || SHA3-512` chain-of-custody verification, Two-Tier PQC signing (`FIPS 204 ML-DSA-87` `4,627 B` inline + Merkle-batched `FIPS 205 SLH-DSA-256s` `29,792 B` archival, enforcing `V5`), `FIPS 203 ML-KEM-1024` (`1,568 B`) HNDL whistleblower/SAR archive verification, Goldilocks 64-query FRI STARK (`p = 2^64 - 2^32 + 1`, `< 4.7 ms`) receipt checks, and `Aegis` volatile-PUF HSM cryo-tamper bounds (`BCH(511,139,55) >= 256 bits`, `< 18.4 µs`).
- **Standardized Outputs:** Emits **OASIS SARIF 2.1.0**, **OWASP CycloneDX 1.6 CBOM**, and structured JSON verification reports.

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

## Programmatic ESM Usage

```js
import { auditAmlBundle, toSarif210, toCycloneDx16Cbom, runSelfTest } from '@syzygy-pqc/aml-sanctions-verify';

const report = auditAmlBundle(bundleObject, { profile: 'all', strict: true });
const sarif = toSarif210(report);
const cbom = toCycloneDx16Cbom(report);
console.log(report.verdict, report.passedCount, report.failedCount);
```

## Exit Codes
- `0` — `COMPLIANT_VERIFIED`
- `2` — `NONCOMPLIANT_VETO_TRIGGERED` (critical/high breach, or warning under `--strict`)
- `3` — `ADVISORY_WARNINGS` (warnings only without `--strict`)
- `64` — `CLI_USAGE_ERROR`

## License
Apache License 2.0 — **`€0 Forever`**.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/aml-sanctions-verify` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €399/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aml-sanctions-verify&cliff=eic-aml-genius-jan&sku=syz-finint-tax-sandbox-mo) |
| **Enterprise Suite (`SYZ-SANCTIONS-SCREEN Enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aml-sanctions-verify&cliff=eic-aml-genius-jan&sku=syz-finint-tax-sandbox-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/aml-sanctions-merkle-screen`) | **Micro-metered** | [`aml-sanctions-merkle-screen`](https://syzygy-pqc.eu/api/x402/invoke/aml-sanctions-merkle-screen) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->

/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Canonical 30-Rule Deterministic Registry (AML-001..AML-030) for @syzygy-pqc/aml-sanctions-verify.
 */

export const VALID_PROFILES = Object.freeze([
  'all',
  'eu-amla-2027',
  'us-fincen-ofac',
  'uk-ofsi-eccta',
  'tbml-chpl',
  'crypto-tfr',
]);

export const RULES_CATALOG = Object.freeze([
  // Module A — Sanctions Screening, Merkle-Delta Whitelists & Extractive Provenance
  { ruleId: 'AML-001', module: 'Module A: Sanctions & Provenance', severity: 'CRITICAL', title: 'Canonical & Transliterated Exact-Match 0.000% FN Gate', statute: 'OFAC SDN / EU FSF / UKSL / UNSC', vetoRef: 'V8', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-002', module: 'Module A: Sanctions & Provenance', severity: 'CRITICAL', title: 'Merkle-Delta Suppression Token (CST) Binding', statute: 'OFAC Oct 2026 / EBA GL 2024/14-15', vetoRef: 'V6', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-003', module: 'Module A: Sanctions & Provenance', severity: 'CRITICAL', title: 'Extractive Byte-Offset Adverse Media Provenance & Darashev Acquittal Lock', statute: 'EU AMLR Art. 76(3) / GDPR Art. 10 / CJEU C-312/24', vetoRef: 'V2/LV5', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-004', module: 'Module A: Sanctions & Provenance', severity: 'CRITICAL', title: 'EU Blocking Statute Reg (EC) No 2271/96 & GDPR Legal Basis Guard', statute: 'Reg (EC) No 2271/96 / GDPR Art. 6(1)(f)', vetoRef: 'LV7', profiles: ['all', 'eu-amla-2027'] },
  { ruleId: 'AML-005', module: 'Module A: Sanctions & Provenance', severity: 'HIGH', title: 'Honest ROC/PR Pareto & Adaptive Conformal Calibration Gate', statute: 'US MRM Apr 2026 (SR 11-7) / FRE 702', vetoRef: 'V8', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },

  // Module B — ISO 20022, SEPA Instant & Crypto Travel Rule
  { ruleId: 'AML-006', module: 'Module B: Payments & Travel Rule', severity: 'CRITICAL', title: 'ISO 20022 pacs.008 CBPR+ Structured Address & ISO 17442 LEI Mod-97', statute: 'SWIFT CBPR+ Nov 2026 / FATF Rec. 16', vetoRef: null, profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-007', module: 'Module B: Payments & Travel Rule', severity: 'CRITICAL', title: 'Payment Wire-Stripping & OWASP ASI01 Remittance Prompt-Injection Guard', statute: 'FATF Rec. 16 / OWASP Agentic ASI01', vetoRef: 'V2', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-008', module: 'Module B: Payments & Travel Rule', severity: 'CRITICAL', title: 'SEPA Instant Reg (EU) 2024/886 <10s SLA & Hawkes Micro-Smurfing Burst Gate', statute: 'Reg (EU) 2024/886 / VoP Oct 2025', vetoRef: null, profiles: ['all', 'eu-amla-2027'] },
  { ruleId: 'AML-009', module: 'Module B: Payments & Travel Rule', severity: 'CRITICAL', title: 'Pure-FHE Real-Time Payment Rail Disqualification', statute: 'Reg (EU) 2024/886 <50 ms SLA', vetoRef: 'V1', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac'] },
  { ruleId: 'AML-010', module: 'Module B: Payments & Travel Rule', severity: 'CRITICAL', title: 'EU TFR Reg (EU) 2023/1113 IVMS101 & Self-Hosted >€1,000 Proof Check', statute: 'Reg (EU) 2023/1113 / FATF Rec. 15', vetoRef: null, profiles: ['all', 'eu-amla-2027', 'crypto-tfr'] },

  // Module C — Cyclic UBO Control Algebra, 50%-Rule, PEP & Procurement Cartels
  { ruleId: 'AML-011', module: 'Module C: UBO & Anti-Corruption', severity: 'CRITICAL', title: 'Cyclic Leontief Ownership Matrix Conservation & Spectral Radius Check', statute: 'FATF Rec. 24 / EU 6AMLD', vetoRef: null, profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-012', module: 'Module C: UBO & Anti-Corruption', severity: 'CRITICAL', title: '4-Regime OFAC / EU-19th / UK-OFSI / BIS 50%-Rule Comparator', statute: 'OFAC 50%-Rule / Reg 2025/2037 / UKSL / BIS 90 FR 47201', vetoRef: null, profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-013', module: 'Module C: UBO & Anti-Corruption', severity: 'HIGH', title: 'Dual-Class Voting Wedge, Shapley-Shubik Power Index & Trust Protector Gate', statute: 'OFAC Control / EU Control / FATF Rec. 25', vetoRef: null, profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-014', module: 'Module C: UBO & Anti-Corruption', severity: 'HIGH', title: 'Non-Blind 4-Tier Kleptocrat PEP / RCA Lifecycle & De-Classification Gate', statute: 'FATF Rec. 12 / EU AMLR / FCA FG25/3', vetoRef: 'LV4', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-015', module: 'Module C: UBO & Anti-Corruption', severity: 'HIGH', title: 'OCDS / EU TED / USASpending Split-Threshold & Bid-Rigging Cartel Verifier', statute: 'EU Dir 2014/24/EU (€140k/€216k/€5.404M) / EPPO', vetoRef: 'LV1', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac'] },

  // Module D — TBML Physics, CHPL Dual-Use, Shadow-Fleet & Crypto Intent-Solver KYT
  { ruleId: 'AML-016', module: 'Module D: TBML, Maritime & Crypto', severity: 'CRITICAL', title: 'TBML ISO 6346 Check-Digit, Container Mass Conservation & Z_MAD Price Band', statute: 'FATF TBML / ISO 6346 / ISO 668/1496', vetoRef: null, profiles: ['all', 'tbml-chpl', 'eu-amla-2027', 'us-fincen-ofac'] },
  { ruleId: 'AML-017', module: 'Module D: TBML, Maritime & Crypto', severity: 'CRITICAL', title: 'CHPL 50-Code & EU Art. 12g No-Russia Clause Transshipment Gate', statute: 'EU Reg 833/2014 Art. 12g / CHPL Tiers 1-4', vetoRef: null, profiles: ['all', 'tbml-chpl', 'eu-amla-2027', 'us-fincen-ofac'] },
  { ruleId: 'AML-018', module: 'Module D: TBML, Maritime & Crypto', severity: 'CRITICAL', title: 'Shadow-Fleet IMO Check-Digit, Archimedes Dark-STS, SAR Hull & GNSS Spoof Separator', statute: 'EU 22nd Sanctions Pkg / OFAC Maritime / G7 Price Cap', vetoRef: 'V8', profiles: ['all', 'tbml-chpl', 'eu-amla-2027', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-019', module: 'Module D: TBML, Maritime & Crypto', severity: 'HIGH', title: 'Intent-Solver orderId Isolation & Honest Unlinkable ZK-Mixer EDD Escalation', statute: 'EU AMLR Art. 79 / MiCA CASP / FinCEN Oct 2026', vetoRef: 'V8', profiles: ['all', 'crypto-tfr', 'eu-amla-2027', 'us-fincen-ofac'] },
  { ruleId: 'AML-020', module: 'Module D: TBML, Maritime & Crypto', severity: 'HIGH', title: 'Silica-Fiber RTT Relativistic Geolock & BaaS FBO Nesting Conservation', statute: 'OFAC Geolocation / US OCC-FDIC-Fed BaaS Orders', vetoRef: null, profiles: ['all', 'crypto-tfr', 'us-fincen-ofac'] },

  // Module E — Lawful PET Federation, GDPR Art. 22, Anti-Tipping-Off & Cross-Division Firewalls
  { ruleId: 'AML-021', module: 'Module E: PETs & Statutory Firewalls', severity: 'CRITICAL', title: 'Lawful Cross-Bank PET Gateway (AMLR Art. 75 / §314(b)) & Hardened TEE Check', statute: 'EU AMLR Art. 75 / 31 CFR §1010.540 / ECCTA s. 189', vetoRef: 'LV6/V7', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-022', module: 'Module E: PETs & Statutory Firewalls', severity: 'CRITICAL', title: 'GDPR Art. 22 Mandatory Human-in-the-Loop (HITL) Sign-Off Gate', statute: 'GDPR Art. 22 / CJEU C-634/21 & C-203/22', vetoRef: 'LV4', profiles: ['all', 'eu-amla-2027', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-023', module: 'Module E: PETs & Statutory Firewalls', severity: 'CRITICAL', title: 'Absolute SAR Confidentiality & Anti-Tipping-Off Egress Vault Isolation', statute: '31 U.S.C. §5318(g)(2) / AMLR Art. 73 / POCA s. 333A', vetoRef: 'LV3', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-024', module: 'Module E: PETs & Statutory Firewalls', severity: 'HIGH', title: 'Explainable Subgraph Motif, Bounded 2-Hop Neighborhood & EU AI Act / MRM Gate', statute: 'EU AI Act Annex III Pt. 6 (EN 18286) / US MRM Apr 2026', vetoRef: 'V3/V4/LV10', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac'] },
  { ruleId: 'AML-025', module: 'Module E: PETs & Statutory Firewalls', severity: 'CRITICAL', title: 'Division #19 <-> #20 Tax-Secrecy Judicial-Order Firewall & Dual-Entity Boundary', statute: '26 U.S.C. §6103(i)(1) / OECD MAAC Art. 22 / EU DAC Art. 16', vetoRef: 'LV11/LV12', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac'] },

  // Module F — Dual-PQC goAML 5.x Vault, Two-Tier Signing, HNDL & Aegis PUF HSM
  { ruleId: 'AML-026', module: 'Module F: Dual-PQC Court Vault', severity: 'CRITICAL', title: 'goAML 5.x / FinCEN XML Schema & SHA-512||SHA3-512 Exhibit Integrity Check', statute: 'UNODC goAML 5.x / FRE 902(14) / eIDAS 2.0 Art. 45k', vetoRef: null, profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac'] },
  { ruleId: 'AML-027', module: 'Module F: Dual-PQC Court Vault', severity: 'CRITICAL', title: 'Two-Tier PQC Signing (ML-DSA-87 Inline + Merkle SLH-DSA-256s Archival)', statute: 'NIST FIPS 204 / FIPS 205 / arXiv:2605.02276', vetoRef: 'V5', profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac'] },
  { ruleId: 'AML-028', module: 'Module F: Dual-PQC Court Vault', severity: 'CRITICAL', title: 'FIPS 203 ML-KEM-1024 HNDL Protection for SAR & Whistleblower Vaults', statute: 'NIST FIPS 203 / BaFin-FINMA-G7 2027-2030 PQC / 31 CFR §501.601', vetoRef: null, profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac', 'uk-ofsi-eccta'] },
  { ruleId: 'AML-029', module: 'Module F: Dual-PQC Court Vault', severity: 'HIGH', title: 'Goldilocks 64-Query FRI ZK-Sanctions / ZK-KYT Proof Parameter Verifier', statute: 'Goldilocks p=2^64-2^32+1 / 128-bit PQ Soundness', vetoRef: 'V7', profiles: ['all', 'crypto-tfr', 'eu-amla-2027', 'us-fincen-ofac'] },
  { ruleId: 'AML-030', module: 'Module F: Dual-PQC Court Vault', severity: 'CRITICAL', title: 'Aegis Volatile-PUF HSM Custody, Threshold Refresh & Cryo-Tamper Bounds', statute: 'CNSA 2.0 Cat 5 / FIPS 140-3 L4 / BCH(511,139,55)', vetoRef: null, profiles: ['all', 'eu-amla-2027', 'us-fincen-ofac'] },
]);

export const RULE_META_BY_ID = Object.freeze(
  Object.fromEntries(RULES_CATALOG.map((r) => [r.ruleId, r])),
);

export function makeFinding(ruleId, status, message, evidence = {}) {
  const meta = RULE_META_BY_ID[ruleId];
  return {
    ruleId,
    module: meta.module,
    severity: meta.severity,
    title: meta.title,
    statute: meta.statute,
    vetoRef: meta.vetoRef,
    status,
    message,
    evidence,
  };
}

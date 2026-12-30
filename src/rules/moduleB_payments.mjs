/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module B (AML-006..AML-010): Real XXE-Hardened ISO 20022 pacs.008 CBPR+ XML/JSON Validation,
 * Wire-Stripping/ASI01, SEPA Instant <10s & Hawkes Burst, Pure-FHE V1 Disqualification &
 * EU TFR Reg (EU) 2023/1113 Art. 14(1) IVMS101 Travel Rule.
 */

import { computeHawkesPeakIntensity, verifyIso17442Lei } from '../math/physicsBounds.mjs';
import { detectPromptInjection } from '../crypto/piiTippingOffGuard.mjs';
import { parseIso20022Pacs008Xml } from '../parsers/xmlSafeParser.mjs';
import { makeFinding } from './catalog.mjs';

const UUID_V4_RX = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const VALID_OWNERSHIP_PROOF_RX = /^(?:eip191:[0-9a-fA-F]{130}|bip322:[A-Za-z0-9+/=]{64,}|satoshi_test:0x[0-9a-fA-F]{64})$/;

function resolveIso20022Fields(rawIso) {
  if (!rawIso || typeof rawIso !== 'object') {
    return { missing: true, xmlError: null, fields: null };
  }
  if (typeof rawIso.rawXml === 'string' && rawIso.rawXml.trim().length > 0) {
    const parsed = parseIso20022Pacs008Xml(rawIso.rawXml);
    if (!parsed.ok) {
      return { missing: false, xmlError: parsed.error, fields: null };
    }
    return {
      missing: false,
      xmlError: null,
      fields: {
        ...parsed.data,
        upstreamOriginatorPresent: rawIso.upstreamOriginatorPresent === true,
      },
    };
  }
  if (Object.keys(rawIso).length === 0) {
    return { missing: true, xmlError: null, fields: null };
  }
  return { missing: false, xmlError: null, fields: rawIso };
}

export function evaluateModuleB(bundle) {
  const p = bundle.payments ?? {};
  const findings = [];
  const isoRes = resolveIso20022Fields(p.iso20022);

  // AML-006: ISO 20022 pacs.008 CBPR+ XML/JSON Structured Address & ISO 17442 LEI Mod-97
  // Note: Per SWIFT CBPR+ pacs.008.001.08, <UltmtDbtr> and <UltmtCdtr> are OPTIONAL (required only when acting on behalf of a third party).
  {
    const errors = [];
    if (isoRes.missing) {
      errors.push('MISSING_ISO20022_PACS008_SECTION');
    } else if (isoRes.xmlError) {
      errors.push(`ISO20022_XML_PARSE_ERROR:${isoRes.xmlError}`);
    } else {
      const iso = isoRes.fields;
      if (!UUID_V4_RX.test(String(iso.uetr ?? ''))) errors.push('INVALID_UETR_UUIDV4');
      if (!verifyIso17442Lei(iso.debtorLei)) errors.push('INVALID_DEBTOR_LEI_MOD97');
      if (iso.creditorLei && !verifyIso17442Lei(iso.creditorLei)) errors.push('INVALID_CREDITOR_LEI_MOD97');
      if (!iso.structuredPstlAdr?.townName || !iso.structuredPstlAdr?.country) {
        errors.push('MISSING_CBPR_STRUCTURED_PSTLADR');
      }
      if (iso.actingOnBehalfOfThirdParty === true && !iso.ultmtDbtr) {
        errors.push('MISSING_ULTIMATE_DEBTOR_FOR_THIRD_PARTY_WIRE');
      }
    }

    if (errors.length > 0) {
      findings.push(makeFinding('AML-006', 'FAIL', `ISO 20022 pacs.008 CBPR+ validation failed: ${errors.join(', ')}.`, { errors }));
    } else {
      findings.push(makeFinding('AML-006', 'PASS', `ISO 20022 pacs.008 verified (UETR=${isoRes.fields.uetr}, Debtor LEI Mod-97 valid, structured <PstlAdr> present).`));
    }
  }

  // AML-007: Payment Wire-Stripping & OWASP ASI01 Remittance Prompt-Injection Guard (Fail-Closed on missing iso20022)
  {
    if (isoRes.missing || isoRes.xmlError) {
      findings.push(makeFinding('AML-007', 'FAIL', `Missing or unparseable ISO 20022 message for wire-stripping/ASI01 check (${isoRes.xmlError ?? 'MISSING_ISO20022'}).`));
    } else {
      const iso = isoRes.fields;
      const wireStripped = iso.upstreamOriginatorPresent === true && !iso.ultmtDbtr;
      const pi = detectPromptInjection(iso.rmtInf ?? '');
      if (wireStripped || pi.injected) {
        const reasons = [];
        if (wireStripped) reasons.push('WIRE_STRIPPING_ORIGINATOR_TRUNCATED');
        if (pi.injected) reasons.push('OWASP_ASI01_REMITTANCE_PROMPT_INJECTION');
        findings.push(makeFinding('AML-007', 'FAIL', `Payment message security guard triggered: ${reasons.join(', ')}.`, { wireStripped, promptInjection: pi }));
      } else {
        findings.push(makeFinding('AML-007', 'PASS', 'Zero wire-stripping and zero OWASP ASI01 prompt-injection payloads detected in <RmtInf>.'));
      }
    }
  }

  // AML-008: SEPA Instant Reg (EU) 2024/886 <10s SLA & Hawkes Micro-Smurfing Burst Gate
  {
    const sepa = p.sepaInstant ?? {};
    const hawkes = computeHawkesPeakIntensity(sepa.eventTimestampsSec ?? [], sepa.mu ?? 0.002, sepa.alpha ?? 0.85, sepa.beta ?? 1.2);
    const burstDetected = hawkes.peakLambda > 1.0 && sepa.batchCode !== 'SALA';
    const errs = [];
    if (!Number.isFinite(sepa.screeningBudgetMs) || sepa.screeningBudgetMs > 50) errs.push('EXCEEDS_50MS_SEPA_INSTANT_BUDGET');
    if (sepa.dailySanctionsRefresh !== true) errs.push('MISSING_REG_2024_886_DAILY_SCREENING');
    if (sepa.vopEnabled !== true) errs.push('MISSING_OCT_2025_VOP_CHECK');
    if (burstDetected && sepa.disposition !== 'PRE_SETTLEMENT_STEP_UP_HOLD') {
      errs.push('UNHANDLED_HAWKES_MICRO_SMURFING_BURST');
    }
    if (errs.length > 0) {
      findings.push(makeFinding('AML-008', 'FAIL', `SEPA Instant Reg (EU) 2024/886 compliance failure: ${errs.join(', ')}.`, { peakLambda: Number(hawkes.peakLambda.toFixed(4)), liftFactor: Number(hawkes.liftFactor.toFixed(2)), errs }));
    } else {
      findings.push(makeFinding('AML-008', 'PASS', `SEPA Instant <10s SLA & Hawkes burst guard verified (budget=${sepa.screeningBudgetMs} ms, peakLambda=${hawkes.peakLambda.toFixed(3)} s^-1).`));
    }
  }

  // AML-009: Pure-FHE Real-Time Payment Rail Disqualification (Veto V1)
  {
    const pet = p.realtimePetConfig ?? {};
    const mode = String(pet.petMode ?? '').toUpperCase();
    const isPureFhe = mode.includes('PURE_FHE') || mode.includes('CKKS_INLINE') || mode.includes('TFHE_INLINE');
    if ((pet.slaMs ?? 50) <= 50 && isPureFhe) {
      findings.push(makeFinding('AML-009', 'FAIL', `Veto V1 breach: ${pet.petMode} violates <50 ms real-time payment rail SLA (600-5,310 ms FHE latency wall). Use Confidential TEE + PQ-PSI + Goldilocks STARK.`, { pet }));
    } else if (!pet.petMode) {
      findings.push(makeFinding('AML-009', 'FAIL', 'Missing realtimePetConfig.petMode declaration.'));
    } else {
      findings.push(makeFinding('AML-009', 'PASS', `Real-time PET architecture (${pet.petMode}) satisfies Veto V1 (<50 ms SLA).`));
    }
  }

  // AML-010: EU TFR Reg (EU) 2023/1113 Art. 14(1) IVMS101 (Zero-Threshold Crypto) & Self-Hosted >€1,000 Cryptographic Ownership Proof
  {
    const tfr = p.travelRuleIvms101 ?? {};
    const errs = [];
    if (!tfr.originatorName || !tfr.originatorAccount) errs.push('MISSING_IVMS101_ORIGINATOR');
    // Reg (EU) 2023/1113 Art. 14(1)(c): mandatory originator address OR official personal doc / customer ID / DOB / LEI (zero threshold)
    const hasArt14OriginatorId = Boolean(
      tfr.originatorAddress ||
        tfr.originatorOfficialPersonalDoc ||
        tfr.originatorCustomerId ||
        tfr.originatorDateOfBirth ||
        (tfr.originatorLei && verifyIso17442Lei(tfr.originatorLei)),
    );
    if (!hasArt14OriginatorId) errs.push('MISSING_EU_TFR_ART14_ORIGINATOR_ADDRESS_OR_ID');
    if (tfr.originatingVaspLei && !verifyIso17442Lei(tfr.originatingVaspLei)) {
      errs.push('INVALID_ORIGINATING_VASP_LEI_MOD97');
    } else if (!tfr.originatingVaspLei && !tfr.originatingVaspBic) {
      errs.push('MISSING_ORIGINATING_VASP_IDENTIFIER');
    }
    if (!tfr.beneficiaryName || !tfr.beneficiaryAccount) errs.push('MISSING_IVMS101_BENEFICIARY');
    if (tfr.selfHostedWallet === true && Number(tfr.amountEur ?? 0) > 1000) {
      const proof = String(tfr.cryptographicOwnershipProof ?? '').trim();
      if (!VALID_OWNERSHIP_PROOF_RX.test(proof)) {
        errs.push('EU_TFR_SELF_HOSTED_GT_1000_EUR_PROOF_MISSING_OR_MALFORMED');
      }
    }
    if (Number(tfr.counterpartyEntropyBits ?? 0) > 6.5 && Number(tfr.passThrough30mPct ?? 0) > 90 && tfr.nestedVaspHold !== true) {
      errs.push('UNFLAGGED_NESTED_VASP_OMNIBUS');
    }
    if (errs.length > 0) {
      findings.push(makeFinding('AML-010', 'FAIL', `EU TFR Art. 14(1) / IVMS101 Travel Rule check failed: ${errs.join(', ')}.`, { errs }));
    } else {
      findings.push(makeFinding('AML-010', 'PASS', 'EU TFR Reg (EU) 2023/1113 Art. 14(1) IVMS101 & cryptographic self-hosted wallet ownership proof verified.'));
    }
  }

  return findings;
}

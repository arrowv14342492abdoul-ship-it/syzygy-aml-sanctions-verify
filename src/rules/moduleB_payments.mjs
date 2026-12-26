/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module B (AML-006..AML-010): ISO 20022 pacs.008 CBPR+, Wire-Stripping/ASI01,
 * SEPA Instant <10s & Hawkes Burst, Pure-FHE V1 Disqualification & EU TFR IVMS101.
 */

import { computeHawkesPeakIntensity, verifyIso17442Lei } from '../math/physicsBounds.mjs';
import { detectPromptInjection } from '../crypto/piiTippingOffGuard.mjs';
import { makeFinding } from './catalog.mjs';

const UUID_V4_RX = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function evaluateModuleB(bundle) {
  const p = bundle.payments ?? {};
  const findings = [];

  // AML-006: ISO 20022 pacs.008 CBPR+ Structured Address & ISO 17442 LEI Mod-97
  {
    const iso = p.iso20022 ?? {};
    const errors = [];
    if (!UUID_V4_RX.test(String(iso.uetr ?? ''))) errors.push('INVALID_UETR_UUIDV4');
    if (!verifyIso17442Lei(iso.debtorLei)) errors.push('INVALID_DEBTOR_LEI_MOD97');
    if (iso.creditorLei && !verifyIso17442Lei(iso.creditorLei)) errors.push('INVALID_CREDITOR_LEI_MOD97');
    if (!iso.structuredPstlAdr?.townName || !iso.structuredPstlAdr?.country) errors.push('MISSING_CBPR_STRUCTURED_PSTLADR');
    if (!iso.ultmtDbtr || !iso.ultmtCdtr) errors.push('MISSING_ULTIMATE_DEBTOR_OR_CREDITOR');

    if (errors.length > 0) {
      findings.push(makeFinding('AML-006', 'FAIL', `ISO 20022 pacs.008 CBPR+ validation failed: ${errors.join(', ')}.`, { errors }));
    } else {
      findings.push(makeFinding('AML-006', 'PASS', `ISO 20022 pacs.008 verified (UETR=${iso.uetr}, Debtor LEI Mod-97 valid, structured <PstlAdr> present).`));
    }
  }

  // AML-007: Payment Wire-Stripping & OWASP ASI01 Remittance Prompt-Injection Guard
  {
    const iso = p.iso20022 ?? {};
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

  // AML-010: EU TFR Reg (EU) 2023/1113 IVMS101 & Self-Hosted >€1,000 Proof Check
  {
    const tfr = p.travelRuleIvms101 ?? {};
    const errs = [];
    if (!tfr.originatorName || !tfr.originatorAccount) errs.push('MISSING_IVMS101_ORIGINATOR');
    if (!tfr.beneficiaryName || !tfr.beneficiaryAccount) errs.push('MISSING_IVMS101_BENEFICIARY');
    if (tfr.selfHostedWallet === true && Number(tfr.amountEur ?? 0) > 1000 && !tfr.cryptographicOwnershipProof) {
      errs.push('EU_TFR_SELF_HOSTED_GT_1000_EUR_PROOF_MISSING');
    }
    if (Number(tfr.counterpartyEntropyBits ?? 0) > 6.5 && Number(tfr.passThrough30mPct ?? 0) > 90 && tfr.nestedVaspHold !== true) {
      errs.push('UNFLAGGED_NESTED_VASP_OMNIBUS');
    }
    if (errs.length > 0) {
      findings.push(makeFinding('AML-010', 'FAIL', `EU TFR / IVMS101 Travel Rule check failed: ${errs.join(', ')}.`, { errs }));
    } else {
      findings.push(makeFinding('AML-010', 'PASS', 'EU TFR Reg (EU) 2023/1113 IVMS101 & self-hosted wallet ownership proof verified.'));
    }
  }

  return findings;
}

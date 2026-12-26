/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module E (AML-021..AML-025): Lawful PET Federation (AMLR Art. 75 / §314(b)),
 * GDPR Art. 22 HITL Gate, 31 U.S.C. §5318(g)(2) Anti-Tipping-Off Isolation,
 * Explainable Subgraph Motifs / EU AI Act / MRM, and Division #19 <-> #20 §6103 Firewall.
 */

import { scanTaxSecrecyMarkers, verifyNoSarOrPiiLeak } from '../crypto/piiTippingOffGuard.mjs';
import { makeFinding } from './catalog.mjs';

const VALID_PET_GATEWAYS = new Set([
  'EU_AMLR_ART75_DPIA_VERIFIED',
  'US_PATRIOT_314B_ACTIVE',
  'UK_ECCTA_S189_ELIGIBLE',
]);

const VALID_JUDICIAL_TAX_STATUTES = new Set([
  '26_USC_6103_I_1',
  'OECD_MAAC_ART_22',
  'EU_DAC_ART_16',
]);

export function evaluateModuleE(bundle) {
  const g = bundle.petAndGovernance ?? {};
  const findings = [];

  // AML-021: Lawful Cross-Bank PET Gateway & Hardened TEE Attestation (LV6 / V7)
  {
    const pet = g.crossBankPet ?? {};
    const leakScan = verifyNoSarOrPiiLeak(pet.egressPayload ?? {});
    const errs = [];
    if (!VALID_PET_GATEWAYS.has(pet.statutoryGateway)) errs.push('MISSING_STATUTORY_PET_GATEWAY_LV6');
    if (Number(pet.rawInnocentPiiBytes ?? 0) > 0 || leakScan.piiLeaks.length > 0) errs.push('RAW_INNOCENT_PII_EXPOSED_TMNL_FAILURE');
    if (pet.teeAttestation?.vmplSplit !== true || pet.teeAttestation?.singleCcxPinned !== true) {
      errs.push('TEE_UNHARDENED_VMPL_OR_CCX_VETO_V7');
    }
    if (pet.teeAttestation?.safeTensorsOnly === false) errs.push('UNSAFE_MODEL_DESERIALIZATION_INSIDE_TEE');
    if (errs.length > 0) {
      findings.push(makeFinding('AML-021', 'FAIL', `Cross-bank PET / TEE hardening check failed: ${errs.join(', ')}.`, { errs, piiLeaks: leakScan.piiLeaks }));
    } else {
      findings.push(makeFinding('AML-021', 'PASS', `Lawful PET federation (${pet.statutoryGateway}) & hardened VMPL0/VMPL1 single-CCX TEE verified (0 B innocent PII).`));
    }
  }

  // AML-022: GDPR Art. 22 Mandatory Human-in-the-Loop (HITL) Sign-Off Gate (LV4)
  {
    const d = g.adverseDisposition ?? {};
    const adverseAction = d.actionType === 'PERMANENT_FREEZE' || d.actionType === 'ACCOUNT_TERMINATION' || d.actionType === 'ONBOARDING_REFUSAL';
    if (adverseAction && (!d.humanReviewerId || !d.reviewedAtIso || !d.plainLanguageRationale || d.solelyAutomated === true)) {
      findings.push(makeFinding('AML-022', 'FAIL', 'LV4 / GDPR Art. 22 breach: adverse customer action executed without signed human MLRO review & plain-language rationale.', { d }));
    } else {
      findings.push(makeFinding('AML-022', 'PASS', `GDPR Art. 22 HITL verified (action=${d.actionType ?? 'NONE'}, reviewer=${d.humanReviewerId ?? 'N/A'}).`));
    }
  }

  // AML-023: Absolute SAR Confidentiality & Anti-Tipping-Off Vault Isolation (LV3)
  {
    const egress = g.customerAndPeerEgress ?? {};
    const scan = verifyNoSarOrPiiLeak(egress);
    if (!scan.clean || scan.sarLeaks.length > 0) {
      findings.push(makeFinding('AML-023', 'FAIL', `LV3 / 31 U.S.C. §5318(g)(2) tipping-off breach: restricted SAR/PII field(s) leaked into egress payload.`, scan));
    } else {
      findings.push(makeFinding('AML-023', 'PASS', '31 U.S.C. §5318(g)(2) / AMLR Art. 73 anti-tipping-off egress isolation verified (0 leaked SAR/STR fields).'));
    }
  }

  // AML-024: Explainable Subgraph Motif, Bounded 2-Hop Neighborhood & EU AI Act / MRM Gate (V3 / V4 / LV10)
  {
    const ml = g.mlExplainability ?? {};
    const errs = [];
    if (ml.explainerType !== 'PGEXPLAINER_SUBGRAPHX_MOTIF' && ml.explainerType !== 'SHAPLEY_SUBGRAPH_MOTIF') {
      errs.push('BLACK_BOX_ML_MISSING_SUBGRAPH_MOTIF_VETO_V3');
    }
    if (!Array.isArray(ml.motifEdges) || ml.motifEdges.length === 0) errs.push('EMPTY_EXPLANATION_MOTIF_WITNESS');
    if (ml.fullGraphRetrainEnabled === true || Number(ml.bounded2HopEdges ?? 999) > 220) {
      errs.push('UNBOUNDED_GRAPH_MESSAGE_PASSING_VETO_V4');
    }
    if (ml.mrmDriftMonitorActive !== true) errs.push('MISSING_APRIL_2026_MRM_DRIFT_MONITOR');
    if (ml.euAiActOversightLogEnabled !== true) errs.push('MISSING_EU_AI_ACT_ANNEX_III_OVERSIGHT_LOG');
    if (errs.length > 0) {
      findings.push(makeFinding('AML-024', 'FAIL', `Explainability / MRM / EU AI Act gate failed: ${errs.join(', ')}.`, { errs }));
    } else {
      findings.push(makeFinding('AML-024', 'PASS', `Explainable motif (${ml.explainerType}, ${ml.bounded2HopEdges} <= 220 2-hop edges) + MRM + EU AI Act Annex III Pt. 6 verified.`));
    }
  }

  // AML-025: Division #19 <-> #20 Tax-Secrecy Judicial-Order Firewall & Dual-Entity Boundary (LV11 / LV12)
  {
    const fw = g.statutoryFirewall ?? {};
    const taxScan = scanTaxSecrecyMarkers(fw.crossDivisionPayload ?? {});
    const errs = [];
    if (taxScan.hasProtectedTaxData) {
      const w = fw.judicialWarrant ?? {};
      const validWarrant =
        VALID_JUDICIAL_TAX_STATUTES.has(w.statute) &&
        Number(w.ttlDays ?? 999) > 0 &&
        Number(w.ttlDays ?? 999) <= 30 &&
        w.dualMlDsa87QuorumSigned === true &&
        Array.isArray(w.boundedSubjectUuids) &&
        w.boundedSubjectUuids.length > 0;
      if (!validWarrant) {
        errs.push('STATUTORY_FIREWALL_BLOCKED_6103_DAC16_5318G2');
      }
    }
    if (fw.commingledEuUsTenantKeys === true) errs.push('DUAL_ENTITY_FOCI_KEY_CONTAMINATION_LV11');
    if (fw.publicDealRoomExposesHardwareOrEnclave === true) errs.push('PUBLIC_DEALROOM_OPSEC_BREACH_LV12');
    if (errs.length > 0) {
      findings.push(makeFinding('AML-025', 'FAIL', `Statutory cross-division / dual-entity firewall breached: ${errs.join(', ')}.`, { errs, taxMarkers: taxScan.matchedPaths }));
    } else {
      findings.push(makeFinding('AML-025', 'PASS', 'Division #19 <-> #20 §6103/MAAC/DAC16 judicial-order firewall & standalone EU/US boundary verified.'));
    }
  }

  return findings;
}

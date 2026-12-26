/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module C (AML-011..AML-015): Cyclic Leontief UBO Solver, 4-Regime 50%-Rule Comparator,
 * Dual-Class / Shapley-Shubik / Trust Protector, 4-Tier Non-Blind PEP & OCDS/TED Cartel Radar.
 */

import { solveCyclicLeontief } from '../math/leontiefSolver.mjs';
import { computeDualClassVotingShare, computeShapleyShubikIndices } from '../math/shapleyShubik.mjs';
import { makeFinding } from './catalog.mjs';

const EU_PROCUREMENT_THRESHOLDS_EUR = {
  CENTRAL_SUPPLIES: 140_000,
  SUBCENTRAL_SUPPLIES: 216_000,
  PUBLIC_WORKS: 5_404_000,
};

export function evaluateModuleC(bundle) {
  const u = bundle.uboAndCorruption ?? {};
  const findings = [];

  // AML-011: Cyclic Leontief Ownership Matrix Conservation & Spectral Radius Check
  {
    const g = u.cyclicGraph ?? {};
    const res = solveCyclicLeontief(g.crossHoldingsMatrixA, g.directSanctioned);
    if (!res.convergent) {
      findings.push(makeFinding('AML-011', 'FAIL', `Leontief solver non-convergent: ${res.errorCode} (rho=${res.spectralRadius}).`, res));
    } else if (res.maxResidualInf > 1e-12) {
      findings.push(makeFinding('AML-011', 'FAIL', `Leontief conservation residual ${res.maxResidualInf} exceeds 1e-12 ceiling.`, res));
    } else {
      const anyBlocked = res.integratedShares.some((x) => x >= 0.5 - 1e-12);
      if (anyBlocked && g.flaggedAsSanctionedByOwnership !== true) {
        findings.push(makeFinding('AML-011', 'FAIL', 'Cyclic cross-shareholding pushed integrated sanctioned ownership >= 50.0% but entity was NOT flagged.', {
          spectralRadius: res.spectralRadius,
          integratedPct: res.integratedShares.map((v) => Number((v * 100).toFixed(2))),
        }));
      } else {
        findings.push(makeFinding('AML-011', 'PASS', `Cyclic Leontief solved (rho=${res.spectralRadius}, residual=${res.maxResidualInf.toExponential(2)}, maxShare=${(Math.max(...res.integratedShares) * 100).toFixed(2)}%).`, {
          integratedPct: res.integratedShares.map((v) => Number((v * 100).toFixed(2))),
        }));
      }
    }
  }

  // AML-012: 4-Regime OFAC / EU-19th / UK-OFSI / BIS 50%-Rule Comparator
  {
    const cmp = u.multiRegime50Rule ?? {};
    const stakes = Array.isArray(cmp.sanctionedOwnerStakesPct) ? cmp.sanctionedOwnerStakesPct : [];
    const aggPct = stakes.reduce((a, b) => a + Number(b || 0), 0);
    const maxSingle = stakes.length > 0 ? Math.max(...stakes.map(Number)) : 0;
    const dec = cmp.decisions ?? {};
    const errs = [];
    if (stakes.length === 0) {
      errs.push('MISSING_SANCTIONED_OWNER_STAKES');
    } else {
      if (aggPct >= 50 && dec.US_OFAC_50_PCT !== 'BLOCKED') errs.push('OFAC_AGGREGATED_50PCT_MISSED');
      if (aggPct >= 50 && dec.EU_RUSSIA_19TH_REG_2025_2037 !== 'BLOCKED') errs.push('EU_19TH_AGGREGATED_50PCT_MISSED');
      if (aggPct >= 50 && maxSingle <= 50 && dec.EU_GENERAL_AND_UK_OFSI !== 'ESCALATE_CONTROL_PRONG') {
        errs.push('EU_GENERAL_UK_OFSI_CONTROL_PRONG_ESCALATION_MISSING');
      }
      if (aggPct >= 50 && !dec.US_BIS_AFFILIATES_RULE) {
        errs.push('BIS_AFFILIATES_RULE_STAY_STATUS_MISSING');
      }
    }
    if (errs.length > 0) {
      findings.push(makeFinding('AML-012', 'FAIL', `4-Regime 50%-rule evaluation mismatch (agg=${aggPct.toFixed(1)}%, maxSingle=${maxSingle.toFixed(1)}%): ${errs.join(', ')}.`, { aggPct, maxSingle, errs }));
    } else {
      findings.push(makeFinding('AML-012', 'PASS', `4-Regime 50%-rule comparator verified (agg=${aggPct.toFixed(1)}%, maxSingle=${maxSingle.toFixed(1)}%).`));
    }
  }

  // AML-013: Dual-Class Voting Wedge, Shapley-Shubik Power Index & Trust Protector Gate
  {
    const ctrl = u.controlAlgebra ?? {};
    const dual = computeDualClassVotingShare(ctrl.dualClassEconomicPct ?? 0, ctrl.dualClassVoteMultiplier ?? 1);
    const ss = computeShapleyShubikIndices(ctrl.votingWeights ?? [], ctrl.votingQuota ?? 51);
    const maxShapley = ss.length > 0 ? Math.max(...ss) : 0;
    const protectorPresent = String(ctrl.trustRole ?? '').toUpperCase() === 'PROTECTOR';
    const controlBreached = dual.votingPct > 50 || maxShapley > 0.5 || protectorPresent;

    if (controlBreached && ctrl.controlThresholdBreached !== true) {
      findings.push(makeFinding('AML-013', 'FAIL', 'Control threshold breached (voting wedge, Shapley-Shubik > 50%, or trust protector) without control alert.', {
        votingPct: Number(dual.votingPct.toFixed(2)),
        maxShapleyPct: Number((maxShapley * 100).toFixed(2)),
        protectorPresent,
      }));
    } else {
      findings.push(makeFinding('AML-013', 'PASS', `Control algebra verified (voting=${dual.votingPct.toFixed(2)}%, Shapley=${(maxShapley * 100).toFixed(2)}%, protector=${protectorPresent}).`));
    }
  }

  // AML-014: Non-Blind 4-Tier Kleptocrat PEP / RCA Lifecycle Gate
  {
    const pep = u.pepLifecycle ?? {};
    const tier = String(pep.pepTier ?? '');
    const months = Number(pep.monthsSinceLeavingOffice ?? 0);
    if (!tier) {
      findings.push(makeFinding('AML-014', 'FAIL', 'Missing pepLifecycle.pepTier classification.'));
    } else if (pep.declassificationAllowed === true && months < 12) {
      findings.push(makeFinding('AML-014', 'FAIL', `FATF Rec. 12 breach: PEP de-classified after only ${months} months (< 12-month floor).`, { pep }));
    } else if (tier === 'TIER_4_HIGH_RISK_KLEPTOCRACY' && pep.declassificationAllowed === true && !pep.mlroSignOffId) {
      findings.push(makeFinding('AML-014', 'FAIL', 'Tier-4 kleptocrat PEP blind time-expiry blocked: explicit MLRO risk review sign-off is mandatory.', { pep }));
    } else {
      findings.push(makeFinding('AML-014', 'PASS', `4-Tier non-blind PEP lifecycle verified (tier=${tier}, monthsOut=${months}).`));
    }
  }

  // AML-015: OCDS / EU TED Split-Threshold & Bid-Rigging Cartel Verifier
  {
    const proc = u.procurementTender ?? {};
    const threshold = EU_PROCUREMENT_THRESHOLDS_EUR[proc.thresholdCategory ?? 'CENTRAL_SUPPLIES'] ?? 140_000;
    const awards = Array.isArray(proc.awardValuesEur) ? proc.awardValuesEur : [];
    const redFlags = [];
    const nearThreshold = awards.filter((v) => v >= threshold * 0.90 && v < threshold);
    if (nearThreshold.length >= 2) redFlags.push('P1_SPLIT_THRESHOLD_STRUCTURING');
    if (Number(proc.winnerAgeDays ?? 999) < 90) redFlags.push('P3_RECENTLY_INCORPORATED_SHELL');
    if (proc.sharedBidderAddressOrDirector === true) redFlags.push('P5_SHARED_BIDDER_CONTROL');
    if (Number(proc.postAwardCostOverrunPct ?? 0) > 20) redFlags.push('P6_POST_AWARD_COST_OVERRUN_GT_20PCT');
    if (Number(proc.singleBidderCount ?? 0) >= 3) redFlags.push('P8_REPEATED_SINGLE_BIDDER');

    if (redFlags.length >= 2 && proc.auditReferralTriggered !== true) {
      findings.push(makeFinding('AML-015', 'FAIL', `Public procurement cartel red flags (${redFlags.length}) fired without human audit referral.`, { redFlags, threshold }));
    } else {
      findings.push(makeFinding('AML-015', 'PASS', `OCDS/EU TED procurement verification passed (${redFlags.length} indicator(s) properly dispositioned against €${threshold.toLocaleString('en-US')} threshold).`, { redFlags }));
    }
  }

  return findings;
}

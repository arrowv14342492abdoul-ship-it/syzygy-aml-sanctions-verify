/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module C (AML-011..AML-015): Cyclic Leontief UBO Solver, 4-Regime 50%-Rule Comparator
 * (distinguishing US OFAC >=50% vs EU General & UK OFSI strictly >50%),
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
    const regime = String(g.thresholdRegime ?? 'US_OFAC').toUpperCase();
    // US OFAC 50% Rule is >= 50.0%; EU General (11697/18) & UK OFSI are strictly > 50.0%
    const isStrictGt50 = regime === 'EU_GENERAL' || regime === 'UK_OFSI';
    if (!res.convergent) {
      findings.push(makeFinding('AML-011', 'FAIL', `Leontief solver non-convergent: ${res.errorCode} (rho=${res.spectralRadius}).`, res));
    } else if (res.maxResidualInf > 1e-12) {
      findings.push(makeFinding('AML-011', 'FAIL', `Leontief conservation residual ${res.maxResidualInf} exceeds 1e-12 ceiling.`, res));
    } else {
      const anyBlocked = res.integratedShares.some((x) =>
        isStrictGt50 ? x > 0.5 + 1e-12 : x >= 0.5 - 1e-12,
      );
      if (anyBlocked && g.flaggedAsSanctionedByOwnership !== true) {
        findings.push(makeFinding('AML-011', 'FAIL', `Cyclic cross-shareholding breached ${isStrictGt50 ? '> 50.0%' : '>= 50.0%'} (${regime}) but entity was NOT flagged.`, {
          regime,
          spectralRadius: res.spectralRadius,
          integratedPct: res.integratedShares.map((v) => Number((v * 100).toFixed(2))),
        }));
      } else {
        findings.push(makeFinding('AML-011', 'PASS', `Cyclic Leontief solved (${regime}, rho=${res.spectralRadius}, residual=${res.maxResidualInf.toExponential(2)}, maxShare=${(Math.max(...res.integratedShares) * 100).toFixed(2)}%).`, {
          regime,
          integratedPct: res.integratedShares.map((v) => Number((v * 100).toFixed(2))),
        }));
      }
    }
  }

  // AML-012: 4-Regime OFAC (>=50% agg) / EU-19th (>=50% agg) / EU General & UK OFSI (strictly >50% single or control prong) / BIS Comparator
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
      // US OFAC 50% Rule: >= 50% aggregated across blocked persons
      if (aggPct >= 50 && dec.US_OFAC_50_PCT !== 'BLOCKED') errs.push('OFAC_AGGREGATED_GE_50PCT_MISSED');
      if (aggPct >= 50 && dec.EU_RUSSIA_19TH_REG_2025_2037 !== 'BLOCKED') errs.push('EU_19TH_AGGREGATED_50PCT_MISSED');

      // EU General (11697/18) & UK OFSI: ownership prong is STRICTLY > 50% single owner; exact 50.0% or aggregated >=50% with maxSingle <= 50% escalates to control prong!
      if (maxSingle > 50 && dec.EU_GENERAL_AND_UK_OFSI !== 'BLOCKED') {
        errs.push('EU_GENERAL_UK_OFSI_GT_50PCT_OWNERSHIP_BLOCK_MISSED');
      } else if (aggPct >= 50 && maxSingle <= 50 && dec.EU_GENERAL_AND_UK_OFSI !== 'ESCALATE_CONTROL_PRONG') {
        errs.push('EU_GENERAL_UK_OFSI_CONTROL_PRONG_ESCALATION_MISSING');
      }

      if (aggPct >= 50 && !dec.US_BIS_AFFILIATES_RULE) {
        errs.push('BIS_AFFILIATES_RULE_STAY_STATUS_MISSING');
      }
    }
    if (errs.length > 0) {
      findings.push(makeFinding('AML-012', 'FAIL', `4-Regime 50%-rule evaluation mismatch (agg=${aggPct.toFixed(1)}%, maxSingle=${maxSingle.toFixed(1)}%): ${errs.join(', ')}.`, { aggPct, maxSingle, errs }));
    } else {
      findings.push(makeFinding('AML-012', 'PASS', `4-Regime 50%-rule comparator verified (US OFAC >=50% vs EU/UK OFSI >50%; agg=${aggPct.toFixed(1)}%, maxSingle=${maxSingle.toFixed(1)}%).`));
    }
  }

  // AML-013: Dual-Class Voting Wedge, Shapley-Shubik Power Index & Trust Protector Gate (Fail-Closed on missing section)
  {
    const ctrl = u.controlAlgebra;
    if (!ctrl || typeof ctrl !== 'object' || !Array.isArray(ctrl.votingWeights) || ctrl.votingWeights.length === 0) {
      findings.push(makeFinding('AML-013', 'FAIL', 'Missing uboAndCorruption.controlAlgebra.votingWeights for Shapley-Shubik & dual-class control audit.'));
    } else {
      const dual = computeDualClassVotingShare(ctrl.dualClassEconomicPct ?? 0, ctrl.dualClassVoteMultiplier ?? 1);
      const ss = computeShapleyShubikIndices(ctrl.votingWeights, ctrl.votingQuota ?? 51);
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

  // AML-015: OCDS / EU TED Split-Threshold & Bid-Rigging Cartel Verifier (Fail-Closed on missing section)
  {
    const proc = u.procurementTender;
    if (!proc || typeof proc !== 'object' || !Array.isArray(proc.awardValuesEur) || proc.awardValuesEur.length === 0) {
      findings.push(makeFinding('AML-015', 'FAIL', 'Missing uboAndCorruption.procurementTender.awardValuesEur for OCDS/EU TED audit.'));
    } else {
      const threshold = EU_PROCUREMENT_THRESHOLDS_EUR[proc.thresholdCategory ?? 'CENTRAL_SUPPLIES'] ?? 140_000;
      const awards = proc.awardValuesEur;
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
  }

  return findings;
}

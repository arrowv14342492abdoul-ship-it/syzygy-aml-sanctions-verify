/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/aml-sanctions-verify@1.0.0 — Zero-Dependency Apache-2.0 Offline Verifier
 * Division #19 · SYZ-AEGIS-FININT (Package #23 · €0 Forever)
 */

import { createHash } from 'node:crypto';
import {
  computeDualFamilyDigests,
  computeMerkleDeltaCstHash,
  FIPS_203_ML_KEM_1024_CT_BYTES,
  FIPS_204_ML_DSA_87_SIG_BYTES,
  FIPS_205_SLH_DSA_256S_SIG_BYTES,
  GOLDILOCKS_PRIME,
  verifySha3MerklePath,
} from './crypto/dualPqcVerify.mjs';
import {
  detectPromptInjection,
  scanTaxSecrecyMarkers,
  verifyNoSarOrPiiLeak,
} from './crypto/piiTippingOffGuard.mjs';
import { toCycloneDx16Cbom } from './formatters/cyclonedx16Cbom.mjs';
import { toSarif210 } from './formatters/sarif210.mjs';
import { estimateSpectralRadius, solveCyclicLeontief } from './math/leontiefSolver.mjs';
import {
  C_FIBER_KM_PER_MS,
  ISO_CONTAINER_LIMITS,
  computeArchimedesDarkStsTonnes,
  computeGnssCircularKinematics,
  computeHawkesPeakIntensity,
  computeMinFiberRttMs,
  computeRobustZMad,
  verifyImoNumber,
  verifyIso17442Lei,
  verifyIso6346Container,
} from './math/physicsBounds.mjs';
import { computeDualClassVotingShare, computeShapleyShubikIndices } from './math/shapleyShubik.mjs';
import { RULE_META_BY_ID, RULES_CATALOG, VALID_PROFILES } from './rules/catalog.mjs';
import { canonicalizeSanctionsName, evaluateModuleA } from './rules/moduleA_sanctions.mjs';
import { evaluateModuleB } from './rules/moduleB_payments.mjs';
import { evaluateModuleC } from './rules/moduleC_uboCorrupt.mjs';
import { CHPL_50_HS6_CODES, evaluateModuleD } from './rules/moduleD_tbmlCrypto.mjs';
import { evaluateModuleE } from './rules/moduleE_petGovernance.mjs';
import { evaluateModuleF } from './rules/moduleF_pqcVault.mjs';

export const TOOL_VERSION = '1.0.0';

/**
 * Build a deterministic, synthetically generated, 100%-PASS golden reference bundle
 * exercising all 30 statutory, mathematical, physics, privacy, and Dual-PQC rules.
 */
export function buildGoldenReferenceBundle() {
  const listVersion = '2026.12.25';
  const leafHashClear = createHash('sha3-512').update('ENT-9001|CLEAN|2026.12.25', 'utf8').digest('hex');
  const cstValid = computeMerkleDeltaCstHash(listVersion, 'ENT-9001', leafHashClear, 'CLEAR');

  const mediaSnapshot =
    'Official Gazette 2026-11-16: Subject X was charged in preliminary inquiry (unadjudicated).';
  const mediaSha256 = createHash('sha256').update(mediaSnapshot, 'utf8').digest('hex');

  const goAmlXml = [
    '<report>',
    '  <rentity_id>NL-BANK-001</rentity_id>',
    '  <report_code>STR</report_code>',
    '  <transaction>',
    '    <transactionnumber>TX-2026-84001</transactionnumber>',
    '    <amount_local>14200</amount_local>',
    '    <t_from_my_client><from_account>NL91ABNA0417164300</from_account></t_from_my_client>',
    '    <t_to_my_client><to_account>DE89370400440532013000</to_account></t_to_my_client>',
    '  </transaction>',
    '</report>',
  ].join('\n');
  const goAmlDigests = computeDualFamilyDigests(goAmlXml);

  return {
    schemaVersion: 'syzygy-aml-bundle-v1',
    sanctions: {
      canonicalWatchlist: ['VTB BANK', 'SBERBANK', 'HUIONE GROUP'],
      screeningProbes: [
        { queryName: 'VTB \u0392ank OOO', matched: true },
        { queryName: 'VTB Logistics GmbH', matched: false },
      ],
      currentListVersion: listVersion,
      currentLeafHashes: { 'ENT-9001': leafHashClear },
      suppressionTokens: [
        {
          entityId: 'ENT-9001',
          listVersion,
          merkleLeafHash: leafHashClear,
          disposition: 'CLEAR',
          cstHashHex: cstValid,
          permanentWhitelist: false,
          autoReleasedWithoutRescreen: false,
        },
      ],
      adverseMediaRecords: [
        {
          caseId: 'AM-2026-01',
          sourceUri: 'https://official-gazette.eu/2026/1116',
          sourceSnapshotText: mediaSnapshot,
          snapshotSha256Hex: mediaSha256,
          startByte: 29,
          endByte: 89,
          excerpt: 'Subject X was charged in preliminary inquiry (unadjudicated)',
          proceduralStage: 'ALLEGATION_UNADJUDICATED',
          appliedRiskWeight: 0.35,
          llmGeneratedUnanchored: false,
        },
        {
          caseId: 'AM-2026-02-ACQUITTED',
          sourceUri: 'https://court-docket.eu/2026/c-312-24',
          sourceSnapshotText: mediaSnapshot,
          snapshotSha256Hex: mediaSha256,
          startByte: 29,
          endByte: 89,
          excerpt: 'Subject X was charged in preliminary inquiry (unadjudicated)',
          proceduralStage: 'ACQUITTED',
          appliedRiskWeight: 0.0,
          llmGeneratedUnanchored: false,
        },
      ],
      blockingStatutePolicy: {
        jurisdiction: 'EU',
        reg2271AnnexedSecondaryOnly: true,
        autoEnforce: false,
        ecArt5_2AuthToken: null,
        gdprLegalBasis: 'ART_6_1_F_LIA_REQUIRED',
      },
      modelScorecard: {
        mode: 'MULTI_MODAL_CONTEXTUAL',
        claimedFpr: 0.00004,
        claimedRecall: 0.89,
        entropyBits: 33.13,
        p99LatencyMs: 3.8,
        conformalAlpha: 0.02,
      },
    },
    payments: {
      iso20022: {
        uetr: '97ed4827-7b6f-4491-a06f-b548d5a7512d',
        debtorLei: '5493001KJTIIGC8Y1R12',
        creditorLei: '5493001KJTIIGC8Y1R12',
        structuredPstlAdr: { townName: 'Amsterdam', country: 'NL' },
        ultmtDbtr: 'Rotterdam Marine Parts B.V.',
        ultmtCdtr: 'Antwerp Industrial Valves N.V.',
        upstreamOriginatorPresent: true,
        rmtInf: 'INV-2026-8841 STANDARD HYDRAULIC VALVES',
      },
      sepaInstant: {
        screeningBudgetMs: 32.0,
        dailySanctionsRefresh: true,
        vopEnabled: true,
        batchCode: 'CORT',
        eventTimestampsSec: Array.from({ length: 24 }, (_, i) => Number((i * 0.35).toFixed(2))),
        disposition: 'PRE_SETTLEMENT_STEP_UP_HOLD',
      },
      realtimePetConfig: {
        rail: 'SEPA_INSTANT',
        slaMs: 50,
        petMode: 'CONFIDENTIAL_TEE_PQ_PSI_GOLDILOCKS_STARK',
      },
      travelRuleIvms101: {
        originatorName: 'Alice Jansen',
        originatorAccount: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
        beneficiaryName: 'Bram de Vries',
        beneficiaryAccount: '0x2546BcD3c84621e976D8185a91A922aE77ECEc30',
        selfHostedWallet: true,
        amountEur: 4500,
        cryptographicOwnershipProof: 'eip191-sig-verified-2026-12-25',
        counterpartyEntropyBits: 3.2,
        passThrough30mPct: 18,
        nestedVaspHold: false,
      },
    },
    uboAndCorruption: {
      cyclicGraph: {
        directSanctioned: [0.42, 0.30, 0.00],
        crossHoldingsMatrixA: [
          [0.00, 0.00, 0.38],
          [0.50, 0.00, 0.00],
          [0.25, 0.65, 0.00],
        ],
        flaggedAsSanctionedByOwnership: true,
      },
      multiRegime50Rule: {
        sanctionedOwnerStakesPct: [18, 17, 17],
        decisions: {
          US_OFAC_50_PCT: 'BLOCKED',
          EU_RUSSIA_19TH_REG_2025_2037: 'BLOCKED',
          EU_GENERAL_AND_UK_OFSI: 'ESCALATE_CONTROL_PRONG',
          US_BIS_AFFILIATES_RULE: 'MONITOR_STAY_JAN10_2027_RED_FLAG_29',
        },
      },
      controlAlgebra: {
        dualClassEconomicPct: 15.0,
        dualClassVoteMultiplier: 10.0,
        votingWeights: [40, 10, 10, 10, 10, 10, 10],
        votingQuota: 51,
        trustRole: 'PROTECTOR',
        controlThresholdBreached: true,
      },
      pepLifecycle: {
        pepTier: 'TIER_4_HIGH_RISK_KLEPTOCRACY',
        monthsSinceLeavingOffice: 18,
        declassificationAllowed: false,
        mlroSignOffId: null,
      },
      procurementTender: {
        thresholdCategory: 'CENTRAL_SUPPLIES',
        awardValuesEur: [138_500, 138_500, 138_500],
        winnerAgeDays: 34,
        sharedBidderAddressOrDirector: true,
        postAwardCostOverrunPct: 31,
        singleBidderCount: 3,
        auditReferralTriggered: true,
      },
    },
    tbmlAndCrypto: {
      tbmlContainer: {
        containerId: 'CSQU3054383',
        containerType: '40FT_HC',
        declaredGrossKg: 21_400,
        cargoDensityKgM3: 1800,
        invoicedUnitPriceUsd: 43.5,
        medianPriceUsd: 42.0,
        madPriceUsd: 4.1,
        tbmlHoldTriggered: false,
      },
      chplExport: {
        hsCode6: '854231',
        buyerCountry: 'DE',
        employees: 140,
        shellAgeDays: 1460,
        euArt12gNoRussiaVleiSigned: true,
        exportHoldTriggered: false,
      },
      maritimeVessel: {
        imoNumber: '9074729',
        lengthM: 245,
        beamM: 42,
        waterplaneCoeff: 0.84,
        deltaDraftM: 0.2,
        aisGapHours: 0,
        loggedPortCall: true,
        sarLengthM: 246.5,
        gnssCircleRadiusM: null,
        speedKnots: 12.5,
        neighborEwCoherence: 0.99,
        sanctionsFlagged: false,
        igPiInsuranceLiveVerified: true,
        shadowFleetHoldTriggered: false,
      },
      cryptoKyt: {
        orderIdCorrelationEnabled: true,
        naivePoolTaintEnabled: false,
        innocentPoolUsersTainted: 0,
        claimedZkDeanonymization: false,
        unscreenedZkMixerExit: true,
        routedToHumanEdd: true,
      },
      photonGeolockAndBaas: {
        claimedDistanceKm: 420,
        observedRttMs: 11.4,
        fboNestingDepth: 2,
        fboSubLedgerSumEur: 1_250_000,
        fboMasterBalanceEur: 1_250_000,
        geolockOrFboHoldTriggered: false,
      },
    },
    petAndGovernance: {
      crossBankPet: {
        statutoryGateway: 'EU_AMLR_ART75_DPIA_VERIFIED',
        rawInnocentPiiBytes: 0,
        egressPayload: { motifFlag: '4_HOP_CYCLE_DETECTED', blindedCounterpartyCount: 4 },
        teeAttestation: {
          provider: 'AMD_SEV_SNP',
          vmplSplit: true,
          singleCcxPinned: true,
          safeTensorsOnly: true,
        },
      },
      adverseDisposition: {
        actionType: 'PERMANENT_FREEZE',
        solelyAutomated: false,
        humanReviewerId: 'MLRO-NL-409',
        reviewedAtIso: '2026-12-25T14:00:00Z',
        plainLanguageRationale: 'Confirmed cyclic 50%-rule ownership link verified via official corporate registries.',
      },
      customerAndPeerEgress: {
        caseStatus: 'ADDITIONAL_DOCUMENTS_REQUESTED',
        publicReference: 'TICKET-88412',
      },
      mlExplainability: {
        explainerType: 'PGEXPLAINER_SUBGRAPHX_MOTIF',
        motifEdges: [
          { from: 'ACCT_A', to: 'ACCT_B', shapleyWeight: 0.42 },
          { from: 'ACCT_B', to: 'ACCT_C', shapleyWeight: 0.38 },
        ],
        bounded2HopEdges: 184,
        fullGraphRetrainEnabled: false,
        mrmDriftMonitorActive: true,
        euAiActOversightLogEnabled: true,
      },
      statutoryFirewall: {
        crossDivisionPayload: { divisionSource: 'DIV_19_FININT', amlSummaryOnly: true },
        judicialWarrant: null,
        commingledEuUsTenantKeys: false,
        publicDealRoomExposesHardwareOrEnclave: false,
      },
    },
    pqcVault: {
      goAmlExhibit: {
        xmlPayload: goAmlXml,
        sha512Hex: goAmlDigests.sha512Hex,
        sha3_512Hex: goAmlDigests.sha3_512Hex,
      },
      twoTierSigning: {
        inlineSigningMode: 'PER_TX_ML_DSA_87',
        inlineAlgorithm: 'FIPS-204-ML-DSA-87',
        inlineSignatureBytes: FIPS_204_ML_DSA_87_SIG_BYTES,
        archivalMode: 'MERKLE_BATCHED_ARCHIVAL',
        archivalAlgorithm: 'FIPS-205-SLH-DSA-256s',
        archivalSignatureBytes: FIPS_205_SLH_DSA_256S_SIG_BYTES,
      },
      kemAlgorithm: 'FIPS-203-ML-KEM-1024',
      kemCiphertextBytes: FIPS_203_ML_KEM_1024_CT_BYTES,
      aeadAlgorithm: 'AES-256-GCM',
      goldilocksStarkProof: {
        fieldPrime: GOLDILOCKS_PRIME.toString(),
        friQueries: 64,
        soundnessBits: 128,
        verifyLatencyMs: 0.848,
        trustedSetupRequired: false,
      },
      aegisHsm: {
        nvmRootSeedBytes: 0,
        bchMinEntropyBits: 263.7,
        cryoZeroizationUs: 13.8,
        thresholdRefreshSec: 60,
        duressCanaryEnabled: true,
      },
    },
  };
}

/**
 * Execute all applicable deterministic AML/Sanctions rules for the chosen profile.
 * @param {Record<string, any>} bundle
 * @param {{ profile?: string, strict?: boolean }} [options]
 */
export function auditAmlBundle(bundle, options = {}) {
  const profile = options.profile ?? 'all';
  if (!VALID_PROFILES.includes(profile)) {
    throw new Error(`INVALID_PROFILE: ${profile}. Valid profiles: ${VALID_PROFILES.join(', ')}`);
  }
  const strict = Boolean(options.strict);
  const allFindings = [
    ...evaluateModuleA(bundle),
    ...evaluateModuleB(bundle),
    ...evaluateModuleC(bundle),
    ...evaluateModuleD(bundle),
    ...evaluateModuleE(bundle),
    ...evaluateModuleF(bundle),
  ];

  const findings =
    profile === 'all'
      ? allFindings
      : allFindings.filter((f) => RULE_META_BY_ID[f.ruleId].profiles.includes(profile));

  const passedCount = findings.filter((f) => f.status === 'PASS').length;
  const failedCount = findings.filter((f) => f.status === 'FAIL').length;
  const warningCount = findings.filter((f) => f.status === 'WARN').length;
  const totalRules = findings.length;
  const scorePct = totalRules > 0 ? Number(((passedCount / totalRules) * 100).toFixed(2)) : 0;

  let verdict = 'COMPLIANT_VERIFIED';
  let exitCode = 0;
  if (failedCount > 0 || (strict && warningCount > 0)) {
    verdict = 'NONCOMPLIANT_VETO_TRIGGERED';
    exitCode = 2;
  } else if (warningCount > 0) {
    verdict = 'ADVISORY_WARNINGS';
    exitCode = 3;
  }

  const evaluatedAtIso = new Date().toISOString();
  const reportDigests = computeDualFamilyDigests(
    JSON.stringify({ profile, verdict, passedCount, failedCount, warningCount, findings }),
  );

  return {
    tool: '@syzygy-pqc/aml-sanctions-verify',
    toolVersion: TOOL_VERSION,
    license: 'Apache-2.0',
    profile,
    strict,
    evaluatedAtIso,
    verdict,
    exitCode,
    totalRules,
    passedCount,
    failedCount,
    warningCount,
    scorePct,
    findings,
    reportDigests,
  };
}

/**
 * Run built-in offline self-test verifying 30/30 golden PASS + critical veto rejections.
 */
export function runSelfTest() {
  const golden = buildGoldenReferenceBundle();
  const goldenReport = auditAmlBundle(golden, { profile: 'all', strict: true });

  // Mutate a clone with 3 flagship adversarial vetoes (V1 pure-FHE, V5 per-tx SLH-DSA, V6 stale CST)
  const hostile = structuredClone(golden);
  hostile.sanctions.suppressionTokens[0].permanentWhitelist = true;
  hostile.payments.realtimePetConfig.petMode = 'PURE_FHE_INLINE';
  hostile.pqcVault.twoTierSigning.inlineSigningMode = 'PER_TX_SLH_DSA_256S';
  const hostileReport = auditAmlBundle(hostile, { profile: 'all', strict: true });

  const hostileFailedIds = new Set(hostileReport.findings.filter((f) => f.status === 'FAIL').map((f) => f.ruleId));
  const ok =
    goldenReport.totalRules === 30 &&
    goldenReport.passedCount === 30 &&
    goldenReport.failedCount === 0 &&
    hostileFailedIds.has('AML-002') &&
    hostileFailedIds.has('AML-009') &&
    hostileFailedIds.has('AML-027');

  return {
    ok,
    goldenPassed: goldenReport.passedCount,
    goldenTotal: goldenReport.totalRules,
    hostileCaught: [...hostileFailedIds],
    reportSha3_512Prefix: goldenReport.reportDigests.sha3_512Hex.slice(0, 24),
  };
}

export {
  CHPL_50_HS6_CODES,
  C_FIBER_KM_PER_MS,
  FIPS_203_ML_KEM_1024_CT_BYTES,
  FIPS_204_ML_DSA_87_SIG_BYTES,
  FIPS_205_SLH_DSA_256S_SIG_BYTES,
  GOLDILOCKS_PRIME,
  ISO_CONTAINER_LIMITS,
  RULE_META_BY_ID,
  RULES_CATALOG,
  VALID_PROFILES,
  canonicalizeSanctionsName,
  computeArchimedesDarkStsTonnes,
  computeDualClassVotingShare,
  computeDualFamilyDigests,
  computeGnssCircularKinematics,
  computeHawkesPeakIntensity,
  computeMerkleDeltaCstHash,
  computeMinFiberRttMs,
  computeRobustZMad,
  computeShapleyShubikIndices,
  detectPromptInjection,
  estimateSpectralRadius,
  scanTaxSecrecyMarkers,
  solveCyclicLeontief,
  toCycloneDx16Cbom,
  toSarif210,
  verifyImoNumber,
  verifyIso17442Lei,
  verifyIso6346Container,
  verifyNoSarOrPiiLeak,
  verifySha3MerklePath,
};

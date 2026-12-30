/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module D (AML-016..AML-020): TBML ISO 6346/Mass/Z_MAD Physics, CHPL 50-Code & EU Art. 12g,
 * Shadow-Fleet IMO/Archimedes/SAR/GNSS Separator, Intent-Solver KYT & Silica-Fiber RTT.
 * All 5 rules fail closed when required bundle sections are absent.
 */

import {
  ISO_CONTAINER_LIMITS,
  computeArchimedesDarkStsTonnes,
  computeGnssCircularKinematics,
  computeMinFiberRttMs,
  computeRobustZMad,
  verifyImoNumber,
  verifyIso6346Container,
} from '../math/physicsBounds.mjs';
import { makeFinding } from './catalog.mjs';

export const CHPL_50_HS6_CODES = new Set([
  '854231', '854232', '854233', '854239', '851762', '852691', '853221', '853224', '854800',
  '847150', '850440', '851769', '852589', '852910', '852990', '853669', '853690', '854110',
  '854121', '854129', '854130', '854149', '854151', '854159', '854160', '848210', '848220',
  '848230', '848250', '880730', '901310', '901380', '901420', '901480', '847180', '848610',
  '848620', '848640', '853400', '854320', '902750', '903020', '903032', '903039', '903082',
  '845710', '845811', '845891', '845961', '846693',
]);

const HIGH_RISK_TRANSSHIPMENT_CORRIDORS = new Set(['KG', 'KZ', 'AM', 'GE', 'AE', 'TR', 'RS', 'HK', 'MO']);

export function evaluateModuleD(bundle) {
  const t = bundle.tbmlAndCrypto ?? {};
  const findings = [];

  // AML-016: TBML ISO 6346 Check-Digit, Container Mass Conservation & Z_MAD Price Band
  {
    const c = t.tbmlContainer;
    if (!c || typeof c !== 'object' || !c.containerId) {
      findings.push(makeFinding('AML-016', 'FAIL', 'Missing tbmlAndCrypto.tbmlContainer payload for ISO 6346 & mass/price physics check.'));
    } else {
      const isoCheck = verifyIso6346Container(c.containerId);
      const lim = ISO_CONTAINER_LIMITS[c.containerType ?? '40FT_HC'] ?? ISO_CONTAINER_LIMITS['40FT_HC'];
      const payloadRatio = Number(c.declaredGrossKg ?? 0) / lim.maxPayloadKg;
      const volumeM3 = c.cargoDensityKgM3 ? Number(c.declaredGrossKg ?? 0) / Number(c.cargoDensityKgM3) : null;
      const volumeUtilPct = volumeM3 !== null ? (volumeM3 / lim.internalVolumeM3) * 100 : null;
      const zMad = c.madPriceUsd ? computeRobustZMad(c.invoicedUnitPriceUsd, c.medianPriceUsd, c.madPriceUsd) : 0;

      const physicsViolations = [];
      if (!isoCheck.valid) physicsViolations.push('ISO6346_CHECKDIGIT_INVALID');
      if (payloadRatio > 1.0) physicsViolations.push('CONTAINER_MASS_IMPOSSIBILITY');
      if (volumeUtilPct !== null && volumeUtilPct < 1.0) physicsViolations.push('GHOST_CONTAINER_VOLUME_UNDER_1PCT');
      if (zMad > 3.5) physicsViolations.push('OVER_OR_UNDER_INVOICING_Z_MAD_GT_3_5');

      if (physicsViolations.length > 0 && c.tbmlHoldTriggered !== true) {
        findings.push(makeFinding('AML-016', 'FAIL', `TBML physics violation(s) not held: ${physicsViolations.join(', ')}.`, {
          isoCheck,
          payloadRatioPct: Number((payloadRatio * 100).toFixed(2)),
          zMad: Number(zMad.toFixed(2)),
        }));
      } else {
        findings.push(makeFinding('AML-016', 'PASS', `TBML container & price physics verified (ISO 6346 valid=${isoCheck.valid}, payload=${(payloadRatio * 100).toFixed(1)}%, Z_MAD=${zMad.toFixed(2)}).`));
      }
    }
  }

  // AML-017: CHPL 50-Code & EU Art. 12g No-Russia Clause Transshipment Gate (Fail-Closed)
  {
    const chpl = t.chplExport;
    if (!chpl || typeof chpl !== 'object' || !chpl.hsCode6 || !chpl.buyerCountry) {
      findings.push(makeFinding('AML-017', 'FAIL', 'Missing tbmlAndCrypto.chplExport (hsCode6, buyerCountry) for CHPL & EU Art. 12g gate.'));
    } else {
      const hs6 = String(chpl.hsCode6 ?? '').replace(/\D/g, '').slice(0, 6);
      const isChpl = CHPL_50_HS6_CODES.has(hs6);
      const highRiskCorridor = HIGH_RISK_TRANSSHIPMENT_CORRIDORS.has(String(chpl.buyerCountry ?? '').toUpperCase());
      const resurrectionShell = Number(chpl.employees ?? 1) === 0 && Number(chpl.shellAgeDays ?? 999) < 90;
      const missingArt12g = isChpl && chpl.euArt12gNoRussiaVleiSigned !== true;

      if ((missingArt12g || (isChpl && highRiskCorridor && resurrectionShell)) && chpl.exportHoldTriggered !== true) {
        findings.push(makeFinding('AML-017', 'FAIL', `CHPL HS ${hs6} dual-use export missing Art. 12g No-Russia attestation or unheld transshipment shell.`, {
          hs6, isChpl, missingArt12g, highRiskCorridor, resurrectionShell,
        }));
      } else {
        findings.push(makeFinding('AML-017', 'PASS', `CHPL 50-code & EU Art. 12g gate verified (HS=${hs6}, Art.12g signed=${Boolean(chpl.euArt12gNoRussiaVleiSigned)}).`));
      }
    }
  }

  // AML-018: Shadow-Fleet IMO, Archimedes Dark-STS, SAR Hull & GNSS Spoof Separator
  {
    const m = t.maritimeVessel;
    if (!m || typeof m !== 'object' || !m.imoNumber) {
      findings.push(makeFinding('AML-018', 'FAIL', 'Missing tbmlAndCrypto.maritimeVessel payload for IMO/Dark-STS/SAR verification.'));
    } else {
      const imoCheck = verifyImoNumber(m.imoNumber);
      const darkStsTonnes = m.deltaDraftM
        ? computeArchimedesDarkStsTonnes(m.lengthM ?? 245, m.beamM ?? 42, m.waterplaneCoeff ?? 0.84, m.deltaDraftM)
        : 0;
      const sarDeltaM = Number.isFinite(m.sarLengthM) && Number.isFinite(m.lengthM) ? Math.abs(m.sarLengthM - m.lengthM) : 0;
      const kin = m.gnssCircleRadiusM ? computeGnssCircularKinematics(m.gnssCircleRadiusM, m.speedKnots ?? 0) : { centripetalAccMs2: 0, turnRateDegPerSec: 0 };
      const deliberateSpoof = kin.centripetalAccMs2 >= 0.05 && Number(m.neighborEwCoherence ?? 0) < 0.20;
      const ambientEwJamming = Number(m.neighborEwCoherence ?? 0) > 0.85;

      const breaches = [];
      if (!imoCheck.valid) breaches.push('IMO_CHECKDIGIT_INVALID');
      if (darkStsTonnes > 5000 && Number(m.aisGapHours ?? 0) >= 6 && m.loggedPortCall !== true) breaches.push('ARCHIMEDES_DARK_STS_UNDOCUMENTED');
      if (sarDeltaM > 8.0) breaches.push('ZOMBIE_VESSEL_SAR_HULL_MISMATCH');
      if (deliberateSpoof) breaches.push('DELIBERATE_GNSS_CROP_CIRCLE_SPOOF');
      if (m.igPiInsuranceLiveVerified === false) breaches.push('INVALID_OR_UNVERIFIED_IG_PI_INSURANCE');

      if (ambientEwJamming && m.sanctionsFlagged === true && breaches.length === 0) {
        findings.push(makeFinding('AML-018', 'FAIL', 'Veto V8 false-positive breach: ambient regional EW jamming (rho_EW > 0.85) was misclassified as deliberate vessel sanctions evasion.', { neighborEwCoherence: m.neighborEwCoherence }));
      } else if (breaches.length > 0 && m.shadowFleetHoldTriggered !== true) {
        findings.push(makeFinding('AML-018', 'FAIL', `Shadow-fleet maritime anomaly not held: ${breaches.join(', ')}.`, { imoCheck, darkStsTonnes: Number(darkStsTonnes.toFixed(1)), sarDeltaM, breaches }));
      } else {
        findings.push(makeFinding('AML-018', 'PASS', `Maritime shadow-fleet physics verified (IMO valid=${imoCheck.valid}, Dark-STS=${darkStsTonnes.toFixed(1)} t, SAR delta=${sarDeltaM.toFixed(1)} m).`));
      }
    }
  }

  // AML-019: Intent-Solver orderId Isolation & Honest Unlinkable ZK-Mixer EDD Escalation
  {
    const kyt = t.cryptoKyt ?? {};
    const errs = [];
    if (kyt.naivePoolTaintEnabled === true || Number(kyt.innocentPoolUsersTainted ?? 0) > 0) {
      errs.push('NAIVE_SOLVER_POOL_TAINT_SPREADING');
    }
    if (kyt.orderIdCorrelationEnabled !== true) errs.push('MISSING_SOLVER_ORDERID_ISOLATION');
    if (kyt.claimedZkDeanonymization === true) errs.push('DISHONEST_ZK_MIXER_DEANONYMIZATION_CLAIM');
    if (kyt.unscreenedZkMixerExit === true && kyt.routedToHumanEdd !== true) {
      errs.push('UNSCREENED_ZK_MIXER_MISSING_MANDATORY_EDD');
    }
    if (errs.length > 0) {
      findings.push(makeFinding('AML-019', 'FAIL', `Crypto KYT intent-solver / ZK-mixer protocol check failed: ${errs.join(', ')}.`, { errs }));
    } else {
      findings.push(makeFinding('AML-019', 'PASS', 'Intent-solver orderId isolation & honest ZK-mixer EDD escalation verified (0 innocent pool users tainted).'));
    }
  }

  // AML-020: Silica-Fiber RTT Relativistic Geolock & BaaS FBO Nesting Conservation (Fail-Closed)
  {
    const geo = t.photonGeolockAndBaas;
    if (!geo || typeof geo !== 'object' || !Number.isFinite(geo.observedRttMs) || !Number.isFinite(geo.fboMasterBalanceEur)) {
      findings.push(makeFinding('AML-020', 'FAIL', 'Missing tbmlAndCrypto.photonGeolockAndBaas telemetry (observedRttMs, fboMasterBalanceEur).'));
    } else {
      const minRttMs = computeMinFiberRttMs(geo.claimedDistanceKm ?? 0);
      const relativisticViolation = Number(geo.observedRttMs) < minRttMs * 0.95;
      const vpnSanctionMismatch = Number(geo.claimedDistanceKm ?? 0) < 100 && Number(geo.observedRttMs) > 100;
      const fboDepthBreach = Number(geo.fboNestingDepth ?? 1) > 2;
      const fboBalanceDiff = Math.abs(Number(geo.fboSubLedgerSumEur ?? 0) - Number(geo.fboMasterBalanceEur));
      const fboConservationBreach = fboBalanceDiff > 0.01;

      const breaches = [];
      if (relativisticViolation) breaches.push('FIBER_RTT_PHYSICALLY_IMPOSSIBLE');
      if (vpnSanctionMismatch) breaches.push('VPN_COMPUTE_CREDIT_DISTANCE_MISMATCH');
      if (fboDepthBreach) breaches.push('BAAS_FBO_NESTING_DEPTH_GT_2');
      if (fboConservationBreach) breaches.push('BAAS_FBO_SUBLEDGER_CONSERVATION_FAIL');

      if (breaches.length > 0 && geo.geolockOrFboHoldTriggered !== true) {
        findings.push(makeFinding('AML-020', 'FAIL', `Photon geolock / BaaS FBO violation not held: ${breaches.join(', ')}.`, {
          minFiberRttMs: Number(minRttMs.toFixed(2)),
          observedRttMs: geo.observedRttMs,
          fboBalanceDiff,
          breaches,
        }));
      } else {
        findings.push(makeFinding('AML-020', 'PASS', `Silica-fiber RTT floor (${minRttMs.toFixed(2)} ms @ 204.22 km/ms) & BaaS FBO nesting conservation verified.`));
      }
    }
  }

  return findings;
}

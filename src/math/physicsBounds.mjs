/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Deterministic Trade, Maritime, Payment & Relativistic Physics Validators:
 *   - ISO 17442 LEI Mod-97 (BigInt exact)
 *   - ISO 6346 Shipping Container Mod-11 Check-Digit
 *   - IMO 7-Digit Vessel Weighted Mod-10 Check-Digit
 *   - ISO 668 / 1496 Container Physical Payload & Volume Conservation
 *   - Archimedes Hydrostatic Dark-STS Mass Displacement
 *   - GNSS Crop-Circle Centripetal Acceleration & Ambient EW Separator
 *   - Z_MAD Robust Price-Band Deviation
 *   - Silica-Fiber Physical Speed-of-Light RTT Bound (c_fiber = 204.22 km/ms)
 *   - Hawkes Point-Process Recursive Burst Peak Intensity
 */

export const C_FIBER_KM_PER_MS = 204.22; // c / n_silica (299,792.458 / 1.468)
export const SEAWATER_DENSITY_T_PER_M3 = 1.025;

export const ISO_CONTAINER_LIMITS = Object.freeze({
  '20FT_STD': { maxPayloadKg: 28_200, internalVolumeM3: 33.2 },
  '40FT_STD': { maxPayloadKg: 28_800, internalVolumeM3: 67.7 },
  '40FT_HC': { maxPayloadKg: 28_600, internalVolumeM3: 76.3 },
});

/**
 * Exact ISO 17442 Legal Entity Identifier (LEI) 20-char Mod-97 validation.
 * Valid example: 5493001KJTIIGC8Y1R12 (mod 97 === 1).
 * @param {string} lei
 * @returns {boolean}
 */
export function verifyIso17442Lei(lei) {
  if (typeof lei !== 'string' || !/^[A-Z0-9]{18}[0-9]{2}$/.test(lei)) {
    return false;
  }
  let expanded = '';
  for (let i = 0; i < lei.length; i += 1) {
    const code = lei.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      expanded += lei[i];
    } else if (code >= 65 && code <= 90) {
      expanded += String(code - 55);
    } else {
      return false;
    }
  }
  return BigInt(expanded) % 97n === 1n;
}

/**
 * Exact ISO 6346 11-character shipping container check-digit verifier.
 * Valid: CSQU3054383 (computed=3 === 3). Forged: CSQU3054393 (computed=9 !== 3).
 * @param {string} containerId
 * @returns {{ valid: boolean, expectedCheckDigit: number | null, actualCheckDigit: number | null }}
 */
export function verifyIso6346Container(containerId) {
  if (typeof containerId !== 'string' || !/^[A-Z]{3}[UJZ][0-9]{7}$/.test(containerId)) {
    return { valid: false, expectedCheckDigit: null, actualCheckDigit: null };
  }
  // ISO 6346 letter-to-numeric table skipping multiples of 11 (11, 22, 33)
  const LETTER_VALS = {
    A: 10, B: 12, C: 13, D: 14, E: 15, F: 16, G: 17, H: 18, I: 19, J: 20,
    K: 21, L: 23, M: 24, N: 25, O: 26, P: 27, Q: 28, R: 29, S: 30, T: 31,
    U: 32, V: 34, W: 35, X: 36, Y: 37, Z: 38,
  };
  let sum = 0;
  for (let i = 0; i < 10; i += 1) {
    const ch = containerId[i];
    const val = i < 4 ? LETTER_VALS[ch] : Number(ch);
    sum += val * (1 << i);
  }
  const rem = sum % 11;
  const expected = rem === 10 ? 0 : rem;
  const actual = Number(containerId[10]);
  return { valid: expected === actual, expectedCheckDigit: expected, actualCheckDigit: actual };
}

/**
 * Exact IMO 7-digit vessel number check-digit verification.
 * Weighted sum d1*7 + d2*6 + d3*5 + d4*4 + d5*3 + d6*2 mod 10 === d7.
 * Valid: 9074729. Forged: 9074728.
 * @param {string | number} imo
 * @returns {{ valid: boolean, expectedCheckDigit: number | null, actualCheckDigit: number | null }}
 */
export function verifyImoNumber(imo) {
  const clean = String(imo ?? '').replace(/^IMO\s*/i, '').trim();
  if (!/^[0-9]{7}$/.test(clean)) {
    return { valid: false, expectedCheckDigit: null, actualCheckDigit: null };
  }
  let sum = 0;
  for (let i = 0; i < 6; i += 1) {
    sum += Number(clean[i]) * (7 - i);
  }
  const expected = sum % 10;
  const actual = Number(clean[6]);
  return { valid: expected === actual, expectedCheckDigit: expected, actualCheckDigit: actual };
}

/**
 * Compute Archimedes Dark-STS hydrostatic mass displacement in metric tonnes.
 * Aframax TV-22: L=245, B=42, C_wp=0.84, deltaDraftM=3.80 -> 33,666.81 t.
 */
export function computeArchimedesDarkStsTonnes(lengthM, beamM, waterplaneCoeff, deltaDraftM) {
  return SEAWATER_DENSITY_T_PER_M3 * lengthM * beamM * waterplaneCoeff * Math.abs(deltaDraftM);
}

/**
 * Compute robust Z_MAD price-band deviation (TV-19d: $78.50 vs median $42.00, MAD $4.10 -> 6.00).
 */
export function computeRobustZMad(unitPrice, medianPrice, madPrice) {
  if (!Number.isFinite(madPrice) || madPrice <= 0) return Number.POSITIVE_INFINITY;
  return (0.6745 * Math.abs(unitPrice - medianPrice)) / madPrice;
}

/**
 * Compute GNSS circular spoof centripetal acceleration a_c = v^2 / R (m/s^2) and turn rate (deg/s).
 * TV-23: R=500 m, speedKnots=12.0 -> v=6.1733 m/s -> a_c=0.07622 m/s^2, omega=0.7074 deg/s.
 */
export function computeGnssCircularKinematics(radiusM, speedKnots) {
  if (!Number.isFinite(radiusM) || radiusM <= 0) {
    return { speedMs: 0, centripetalAccMs2: 0, turnRateDegPerSec: 0 };
  }
  const speedMs = speedKnots * 0.514444;
  const centripetalAccMs2 = (speedMs * speedMs) / radiusM;
  const turnRateDegPerSec = (speedMs / radiusM) * (180 / Math.PI);
  return { speedMs, centripetalAccMs2, turnRateDegPerSec };
}

/**
 * Compute physical minimum round-trip optical fiber latency (ms) over distance (km).
 * TV-30: 10,280 km -> (2 * 10,280) / 204.22 = 100.676 ms.
 */
export function computeMinFiberRttMs(distanceKm) {
  return (2 * Math.max(0, distanceKm)) / C_FIBER_KM_PER_MS;
}

/**
 * Compute exact recursive right-continuous post-arrival Hawkes peak intensity
 *   lambda(t_i^+) = mu + alpha * sum_{j <= i} exp(-beta * (t_i - t_j))
 * TV-18: 24 transfers spaced 0.35s, mu=0.002, alpha=0.85, beta=1.2 -> peak ~ 2.48 s^-1 (>1,200x lift).
 */
export function computeHawkesPeakIntensity(timestampsSec, mu = 0.002, alpha = 0.85, beta = 1.2) {
  if (!Array.isArray(timestampsSec) || timestampsSec.length === 0) {
    return { peakLambda: mu, liftFactor: 1 };
  }
  const sorted = [...timestampsSec].sort((a, b) => a - b);
  let r = 0;
  let peak = mu;
  for (let i = 0; i < sorted.length; i += 1) {
    if (i === 0) {
      r = 1;
    } else {
      const dt = Math.max(0, sorted[i] - sorted[i - 1]);
      r = 1 + Math.exp(-beta * dt) * r;
    }
    const lam = mu + alpha * r;
    if (lam > peak) peak = lam;
  }
  return { peakLambda: peak, liftFactor: mu > 0 ? peak / mu : peak };
}

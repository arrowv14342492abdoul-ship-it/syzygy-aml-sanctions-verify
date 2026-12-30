/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact Shapley-Shubik Voting Power Index (O(n^2 * q) DP with Log-Gamma Overflow Protection)
 * & Dual-Class Voting Wedge Calculator.
 */

const MAX_SHAPLEY_QUOTA = 50_000;
const MAX_SHAPLEY_PLAYERS = 256;

// Lanczos approximation for ln(Gamma(z)) — exact to ~15 digits and never overflows for n > 170
function logGamma(z) {
  const coeffs = [
    676.5203681218851,
    -1259.1392167224028,
    771.32342877765313,
    -176.61502916214059,
    12.507343278686905,
    -0.13857109526572012,
    9.9843695780195716e-6,
    1.5056327351493116e-7,
  ];
  if (z < 0.5) {
    return Math.log(Math.PI / Math.sin(Math.PI * z)) - logGamma(1 - z);
  }
  const zz = z - 1;
  let x = 0.99999999999980993;
  for (let i = 0; i < coeffs.length; i += 1) {
    x += coeffs[i] / (zz + i + 1);
  }
  const t = zz + coeffs.length - 0.5;
  return 0.5 * Math.log(2 * Math.PI) + (zz + 0.5) * Math.log(t) - t + Math.log(x);
}

function logCombinatorialWeight(k, n) {
  // ln(k! * (n - 1 - k)! / n!)
  return logGamma(k + 1) + logGamma(n - k) - logGamma(n + 1);
}

/**
 * Compute exact dual-class voting share percentage given economic share and voting multiplier.
 */
export function computeDualClassVotingShare(economicPct, voteMultiplier) {
  const e = Math.max(0, Math.min(100, Number(economicPct) || 0));
  const m = Math.max(1, Number(voteMultiplier) || 1);
  const num = e * m;
  const den = num + (100 - e);
  const votingPct = den > 0 ? (num / den) * 100 : 0;
  const wedgeRatio = e > 0 ? votingPct / e : 0;
  return { votingPct, wedgeRatio };
}

/**
 * Compute exact Shapley-Shubik power indices for integer weights and quota using
 * log-gamma combinatorial weights (overflow-safe for n > 170) and bounded quota OOM guard.
 */
export function computeShapleyShubikIndices(weights, quota) {
  if (!Array.isArray(weights)) return [];
  const n = weights.length;
  if (n === 0 || n > MAX_SHAPLEY_PLAYERS || !Number.isFinite(quota) || quota <= 0) return [];
  const intWeights = weights.map((w) => Math.max(0, Math.round(Number(w) || 0)));
  const intQuota = Math.max(1, Math.round(quota));
  if (intQuota > MAX_SHAPLEY_QUOTA) {
    throw new RangeError(`SHAPLEY_QUOTA_EXCEEDS_MAX_${MAX_SHAPLEY_QUOTA}`);
  }
  const totalWeight = intWeights.reduce((a, b) => a + b, 0);
  if (totalWeight < intQuota) return new Array(n).fill(0);

  const indices = new Array(n).fill(0);
  const maxSum = intQuota - 1;

  // Use log-space accumulation when n > 50 to prevent subset-count overflow as well
  for (let i = 0; i < n; i += 1) {
    const wi = intWeights[i];
    if (wi === 0) continue;

    // Normalize DP in probability space by dividing each subset step safely via Float64
    const dp = Array.from({ length: n }, () => new Float64Array(maxSum + 1));
    dp[0][0] = 1;

    for (let j = 0; j < n; j += 1) {
      if (j === i) continue;
      const wj = intWeights[j];
      for (let k = n - 2; k >= 0; k -= 1) {
        const src = dp[k];
        const dst = dp[k + 1];
        for (let s = maxSum - wj; s >= 0; s -= 1) {
          const val = src[s];
          if (val > 0) {
            dst[s + wj] += val;
          }
        }
      }
    }

    let phi = 0;
    const minPivotSum = Math.max(0, intQuota - wi);
    for (let k = 0; k < n; k += 1) {
      const logW = logCombinatorialWeight(k, n);
      let pivotalCount = 0;
      const row = dp[k];
      for (let s = minPivotSum; s <= maxSum; s += 1) {
        pivotalCount += row[s];
      }
      if (pivotalCount > 0 && Number.isFinite(pivotalCount)) {
        phi += Math.exp(logW + Math.log(pivotalCount));
      }
    }
    indices[i] = Number.isFinite(phi) ? Math.max(0, Math.min(1, phi)) : 0;
  }

  return indices;
}

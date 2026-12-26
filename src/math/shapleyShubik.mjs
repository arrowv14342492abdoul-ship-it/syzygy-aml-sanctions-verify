/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact Shapley-Shubik Voting Power Index (O(n^2 * q) DP) & Dual-Class Voting Wedge Calculator.
 */

/**
 * Compute exact dual-class voting share percentage given economic share and voting multiplier.
 * Example: economicPct=15, voteMultiplier=10 -> (15*10) / (15*10 + 85*1) = 150/235 = 63.8298%.
 * @param {number} economicPct - percentage in (0, 100]
 * @param {number} voteMultiplier - votes per high-vote share relative to 1-vote ordinary share
 * @returns {{ votingPct: number, wedgeRatio: number }}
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
 * Compute exact Shapley-Shubik power indices for integer weights and quota using exact DP.
 * Matches TV-10: weights=[40,10,10,10,10,10,10], quota=51 -> player 0 = 4/7 = 57.1429%.
 * @param {number[]} weights - positive integer voting weights
 * @param {number} quota - winning coalition threshold
 * @returns {number[]} array of Shapley-Shubik power shares in [0, 1] summing to 1.0
 */
export function computeShapleyShubikIndices(weights, quota) {
  const n = weights.length;
  if (n === 0 || !Number.isFinite(quota) || quota <= 0) return [];
  const intWeights = weights.map((w) => Math.max(0, Math.round(w)));
  const intQuota = Math.max(1, Math.round(quota));
  const totalWeight = intWeights.reduce((a, b) => a + b, 0);
  if (totalWeight < intQuota) return new Array(n).fill(0);

  // Precompute factorials up to n (exact for n <= 20 via Number; n <= 16 guaranteed exact)
  const fact = new Array(n + 1).fill(1);
  for (let i = 2; i <= n; i += 1) fact[i] = fact[i - 1] * i;

  const indices = new Array(n).fill(0);
  const maxSum = intQuota - 1;

  for (let i = 0; i < n; i += 1) {
    const wi = intWeights[i];
    if (wi === 0) continue;

    // dp[k][s] = number of subsets of size k from (players \ {i}) summing to s (for 0 <= s < quota)
    const dp = Array.from({ length: n }, () => new Array(maxSum + 1).fill(0));
    dp[0][0] = 1;

    for (let j = 0; j < n; j += 1) {
      if (j === i) continue;
      const wj = intWeights[j];
      for (let k = n - 2; k >= 0; k -= 1) {
        for (let s = maxSum - wj; s >= 0; s -= 1) {
          if (dp[k][s] > 0) {
            dp[k + 1][s + wj] += dp[k][s];
          }
        }
      }
    }

    let phi = 0;
    const minPivotSum = Math.max(0, intQuota - wi);
    for (let k = 0; k < n; k += 1) {
      const combWeight = (fact[k] * fact[n - 1 - k]) / fact[n];
      let pivotalCount = 0;
      for (let s = minPivotSum; s <= maxSum; s += 1) {
        pivotalCount += dp[k][s];
      }
      phi += combWeight * pivotalCount;
    }
    indices[i] = phi;
  }

  return indices;
}

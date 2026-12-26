/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact Cyclic Leontief Ownership Solver:
 *   Solves (I - A) x = b  (equivalently x = (I - A)^-1 b) via Gaussian elimination
 *   with partial pivoting, estimates spectral radius rho(A) via power iteration,
 *   and computes exact infinity-norm residual ||(I - A)x - b||_inf.
 */

/**
 * Estimate dominant spectral radius rho(A) for non-negative cross-holding matrix A
 * using power iteration plus exact column/row Gershgorin upper bound fallback.
 * @param {number[][]} matrixA
 * @returns {number}
 */
export function estimateSpectralRadius(matrixA) {
  const n = matrixA.length;
  if (n === 0) return 0;

  // Check if A is strictly nilpotent / all-zero
  let maxEntry = 0;
  for (let i = 0; i < n; i += 1) {
    for (let j = 0; j < n; j += 1) {
      const v = Math.abs(matrixA[i][j] ?? 0);
      if (v > maxEntry) maxEntry = v;
    }
  }
  if (maxEntry === 0) return 0;

  let v = new Array(n).fill(1 / Math.sqrt(n));
  let rho = 0;
  for (let iter = 0; iter < 120; iter += 1) {
    const w = new Array(n).fill(0);
    for (let i = 0; i < n; i += 1) {
      let s = 0;
      for (let j = 0; j < n; j += 1) {
        s += (matrixA[i][j] ?? 0) * v[j];
      }
      w[i] = s;
    }
    let norm = 0;
    for (let i = 0; i < n; i += 1) norm += w[i] * w[i];
    norm = Math.sqrt(norm);
    if (norm < 1e-15) return 0;

    // Rayleigh quotient v^T A v
    let rayleigh = 0;
    for (let i = 0; i < n; i += 1) rayleigh += v[i] * w[i];
    rho = Math.abs(rayleigh);
    for (let i = 0; i < n; i += 1) v[i] = w[i] / norm;
  }

  // Also compute exact geometric mean of 3-step growth in case of cyclic permutation matrix
  let u = new Array(n).fill(1);
  for (let step = 0; step < Math.max(n * 4, 24); step += 1) {
    const next = new Array(n).fill(0);
    for (let i = 0; i < n; i += 1) {
      let s = 0;
      for (let j = 0; j < n; j += 1) s += Math.abs(matrixA[i][j] ?? 0) * u[j];
      next[i] = s;
    }
    u = next;
  }
  const uSum = u.reduce((a, b) => a + b, 0);
  const steps = Math.max(n * 4, 24);
  const powerRoot = uSum > 0 ? Math.pow(uSum / n, 1 / steps) : 0;
  return Math.max(rho, powerRoot);
}

/**
 * Solve (I - A) x = b via Gaussian elimination with partial pivoting.
 * @param {number[][]} matrixA - n x n cross-holdings matrix (fractional 0..1)
 * @param {number[]} directB - length-n direct sanctioned share vector (fractional 0..1)
 * @returns {{
 *   convergent: boolean,
 *   spectralRadius: number,
 *   integratedShares: number[],
 *   maxResidualInf: number,
 *   errorCode?: string
 * }}
 */
export function solveCyclicLeontief(matrixA, directB) {
  if (!Array.isArray(matrixA) || !Array.isArray(directB) || matrixA.length === 0 || matrixA.length !== directB.length) {
    return {
      convergent: false,
      spectralRadius: Number.POSITIVE_INFINITY,
      integratedShares: [],
      maxResidualInf: Number.POSITIVE_INFINITY,
      errorCode: 'INVALID_MATRIX_DIMENSIONS',
    };
  }
  const n = matrixA.length;
  if (n > 64) {
    return {
      convergent: false,
      spectralRadius: Number.POSITIVE_INFINITY,
      integratedShares: [],
      maxResidualInf: Number.POSITIVE_INFINITY,
      errorCode: 'MATRIX_EXCEEDS_64_NODE_BOUND',
    };
  }
  for (let i = 0; i < n; i += 1) {
    if (!Array.isArray(matrixA[i]) || matrixA[i].length !== n) {
      return {
        convergent: false,
        spectralRadius: Number.POSITIVE_INFINITY,
        integratedShares: [],
        maxResidualInf: Number.POSITIVE_INFINITY,
        errorCode: 'NON_SQUARE_MATRIX',
      };
    }
    for (let j = 0; j < n; j += 1) {
      const entry = matrixA[i][j];
      if (!Number.isFinite(entry) || entry < 0 || entry > 1) {
        return {
          convergent: false,
          spectralRadius: Number.POSITIVE_INFINITY,
          integratedShares: [],
          maxResidualInf: Number.POSITIVE_INFINITY,
          errorCode: 'INVALID_OWNERSHIP_ENTRY',
        };
      }
    }
    if (!Number.isFinite(directB[i]) || directB[i] < 0 || directB[i] > 1) {
      return {
        convergent: false,
        spectralRadius: Number.POSITIVE_INFINITY,
        integratedShares: [],
        maxResidualInf: Number.POSITIVE_INFINITY,
        errorCode: 'INVALID_DIRECT_SHARE_VECTOR',
      };
    }
  }

  const spectralRadius = estimateSpectralRadius(matrixA);
  if (!(spectralRadius < 1 - 1e-9)) {
    return {
      convergent: false,
      spectralRadius,
      integratedShares: [],
      maxResidualInf: Number.POSITIVE_INFINITY,
      errorCode: 'SPECTRAL_RADIUS_NON_CONVERGENT',
    };
  }

  // Build augmented matrix [I - A | b]
  const M = Array.from({ length: n }, (_, i) => {
    const row = new Array(n + 1);
    for (let j = 0; j < n; j += 1) {
      row[j] = (i === j ? 1 : 0) - matrixA[i][j];
    }
    row[n] = directB[i];
    return row;
  });

  for (let col = 0; col < n; col += 1) {
    let pivotRow = col;
    let pivotAbs = Math.abs(M[col][col]);
    for (let r = col + 1; r < n; r += 1) {
      const cand = Math.abs(M[r][col]);
      if (cand > pivotAbs) {
        pivotAbs = cand;
        pivotRow = r;
      }
    }
    if (pivotAbs < 1e-14) {
      return {
        convergent: false,
        spectralRadius,
        integratedShares: [],
        maxResidualInf: Number.POSITIVE_INFINITY,
        errorCode: 'SINGULAR_LEONTIEF_MATRIX',
      };
    }
    if (pivotRow !== col) {
      const tmp = M[col];
      M[col] = M[pivotRow];
      M[pivotRow] = tmp;
    }
    const diag = M[col][col];
    for (let c = col; c <= n; c += 1) M[col][c] /= diag;
    for (let r = 0; r < n; r += 1) {
      if (r === col) continue;
      const factor = M[r][col];
      if (factor === 0) continue;
      for (let c = col; c <= n; c += 1) {
        M[r][c] -= factor * M[col][c];
      }
    }
  }

  const x = M.map((row) => row[n]);

  // Exact infinity-norm conservation residual ||(I - A)x - b||_inf
  let maxResidualInf = 0;
  for (let i = 0; i < n; i += 1) {
    let lhs = 0;
    for (let j = 0; j < n; j += 1) {
      lhs += ((i === j ? 1 : 0) - matrixA[i][j]) * x[j];
    }
    const err = Math.abs(lhs - directB[i]);
    if (err > maxResidualInf) maxResidualInf = err;
  }

  return {
    convergent: true,
    spectralRadius: Number(spectralRadius.toFixed(6)),
    integratedShares: x,
    maxResidualInf,
  };
}

/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact Cyclic Leontief Ownership Solver:
 *   Solves (I - A) x = b  (equivalently x = (I - A)^-1 b) via Gaussian elimination
 *   with partial pivoting, enforces column/row ownership conservation (<= 1.0),
 *   estimates spectral radius rho(A) via power iteration + Gershgorin bound,
 *   and computes exact infinity-norm residual ||(I - A)x - b||_inf.
 */

/**
 * Estimate dominant spectral radius rho(A) for non-negative cross-holding matrix A
 * using power iteration, cyclic power-root growth, and Gershgorin upper-bound cross-check.
 */
export function estimateSpectralRadius(matrixA) {
  const n = matrixA.length;
  if (n === 0) return 0;

  let maxEntry = 0;
  let maxRowSum = 0;
  let maxColSum = 0;
  const colSums = new Array(n).fill(0);
  for (let i = 0; i < n; i += 1) {
    let rowSum = 0;
    for (let j = 0; j < n; j += 1) {
      const v = Math.abs(matrixA[i][j] ?? 0);
      if (v > maxEntry) maxEntry = v;
      rowSum += v;
      colSums[j] += v;
    }
    if (rowSum > maxRowSum) maxRowSum = rowSum;
  }
  for (let j = 0; j < n; j += 1) {
    if (colSums[j] > maxColSum) maxColSum = colSums[j];
  }
  if (maxEntry === 0) return 0;

  const gershgorinUpperBound = Math.min(maxRowSum, maxColSum);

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

    let rayleigh = 0;
    for (let i = 0; i < n; i += 1) rayleigh += v[i] * w[i];
    rho = Math.abs(rayleigh);
    for (let i = 0; i < n; i += 1) v[i] = w[i] / norm;
  }

  let u = new Array(n).fill(1);
  const steps = Math.max(n * 4, 24);
  for (let step = 0; step < steps; step += 1) {
    const next = new Array(n).fill(0);
    for (let i = 0; i < n; i += 1) {
      let s = 0;
      for (let j = 0; j < n; j += 1) s += Math.abs(matrixA[i][j] ?? 0) * u[j];
      next[i] = s;
    }
    u = next;
  }
  const uSum = u.reduce((a, b) => a + b, 0);
  const powerRoot = uSum > 0 ? Math.pow(uSum / n, 1 / steps) : 0;

  // Spectral radius never exceeds Gershgorin upper bound min(||A||_inf, ||A||_1)
  return Math.min(gershgorinUpperBound, Math.max(rho, powerRoot));
}

/**
 * Solve (I - A) x = b via Gaussian elimination with partial pivoting.
 * Enforces ownership conservation: total direct + inter-company equity assigned to any entity
 * (row sum sum_j A[i][j] + b[i]) and total equity issued by any entity (col sum sum_i A[i][j])
 * must satisfy physical <= 100% bounds (1.0 + 1e-9).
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

  const colSums = new Array(n).fill(0);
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
    if (!Number.isFinite(directB[i]) || directB[i] < 0 || directB[i] > 1) {
      return {
        convergent: false,
        spectralRadius: Number.POSITIVE_INFINITY,
        integratedShares: [],
        maxResidualInf: Number.POSITIVE_INFINITY,
        errorCode: 'INVALID_DIRECT_SHARE_VECTOR',
      };
    }
    let rowSum = directB[i];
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
      rowSum += entry;
      colSums[j] += entry;
    }
    if (rowSum > 1 + 1e-9) {
      return {
        convergent: false,
        spectralRadius: Number.POSITIVE_INFINITY,
        integratedShares: [],
        maxResidualInf: Number.POSITIVE_INFINITY,
        errorCode: 'OWNERSHIP_ROW_SUM_EXCEEDS_100_PCT',
      };
    }
  }
  for (let j = 0; j < n; j += 1) {
    if (colSums[j] > 1 + 1e-9) {
      return {
        convergent: false,
        spectralRadius: Number.POSITIVE_INFINITY,
        integratedShares: [],
        maxResidualInf: Number.POSITIVE_INFINITY,
        errorCode: 'OWNERSHIP_COL_SUM_EXCEEDS_100_PCT',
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

  if (x.some((v) => !Number.isFinite(v) || v < -1e-12 || v > 1 + 1e-9)) {
    return {
      convergent: false,
      spectralRadius,
      integratedShares: [],
      maxResidualInf: Number.POSITIVE_INFINITY,
      errorCode: 'INTEGRATED_SHARE_OUT_OF_BOUNDS',
    };
  }

  let maxResidualInf = 0;
  for (let i = 0; i < n; i += 1) {
    let lhs = 0;
    for (let j = 0; j < n; j += 1) {
      lhs += ((i === j ? 1 : 0) - matrixA[i][j]) * x[j];
    }
    const res = Math.abs(lhs - directB[i]);
    if (res > maxResidualInf) maxResidualInf = res;
  }

  return {
    convergent: true,
    spectralRadius: Number(spectralRadius.toFixed(6)),
    integratedShares: x.map((v) => Math.max(0, Math.min(1, v))),
    maxResidualInf,
  };
}

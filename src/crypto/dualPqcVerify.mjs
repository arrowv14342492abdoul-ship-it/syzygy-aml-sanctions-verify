/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Offline Dual-Family Hashing (SHA-512 || SHA3-512), Merkle-Delta CST Validation,
 * FIPS 203/204/205 Envelope Size Verification & Goldilocks FRI Field Integrity.
 */

import { createHash } from 'node:crypto';

export const GOLDILOCKS_PRIME = 18446744069414584321n; // 2^64 - 2^32 + 1
export const FIPS_203_ML_KEM_1024_CT_BYTES = 1568;
export const FIPS_204_ML_DSA_87_SIG_BYTES = 4627;
export const FIPS_205_SLH_DSA_256S_SIG_BYTES = 29792;

/**
 * Compute real Node.js dual-family transcript digest (SHA-512 + SHA3-512).
 * @param {string | Buffer} payload
 * @returns {{ sha512Hex: string, sha3_512Hex: string, sha256Hex: string }}
 */
export function computeDualFamilyDigests(payload) {
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload ?? ''), 'utf8');
  return {
    sha512Hex: createHash('sha512').update(buf).digest('hex'),
    sha3_512Hex: createHash('sha3-512').update(buf).digest('hex'),
    sha256Hex: createHash('sha256').update(buf).digest('hex'),
  };
}

/**
 * Deterministically derive Merkle-Delta Cryptographic Suppression Token (CST) digest:
 *   SHA3-512(listVersion | entityId | entryContentHash | disposition)
 */
export function computeMerkleDeltaCstHash(listVersion, entityId, entryContentHash, disposition = 'CLEAR') {
  const canonical = `${String(listVersion)}|${String(entityId)}|${String(entryContentHash)}|${String(disposition)}`;
  return createHash('sha3-512').update(canonical, 'utf8').digest('hex');
}

/**
 * Verify a hex string has exact expected byte length and valid hexadecimal format.
 */
export function isHexOfByteLength(hexStr, expectedBytes) {
  if (typeof hexStr !== 'string') return false;
  const clean = hexStr.startsWith('0x') ? hexStr.slice(2) : hexStr;
  return clean.length === expectedBytes * 2 && /^[0-9a-fA-F]+$/.test(clean);
}

/**
 * Verify a Merkle inclusion path of SHA3-512 hashes from leafHash to expectedRootHex.
 * Each step is { siblingHex: string, position: 'left' | 'right' }.
 */
export function verifySha3MerklePath(leafHex, pathSteps, expectedRootHex) {
  if (typeof leafHex !== 'string' || !Array.isArray(pathSteps) || typeof expectedRootHex !== 'string') {
    return false;
  }
  let acc = leafHex.toLowerCase();
  for (const step of pathSteps) {
    if (!step || typeof step.siblingHex !== 'string') return false;
    const sib = step.siblingHex.toLowerCase();
    const combined = step.position === 'left' ? `${sib}${acc}` : `${acc}${sib}`;
    acc = createHash('sha3-512').update(combined, 'utf8').digest('hex');
  }
  return acc === expectedRootHex.toLowerCase();
}

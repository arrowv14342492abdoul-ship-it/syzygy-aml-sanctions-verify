/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Real Portable FIPS 204 (ML-DSA-87) & FIPS 205 (SLH-DSA-SHAKE-256s) Signature Verification
 * via `@noble/post-quantum`, Dual-Family Hashing (SHA-512 || SHA3-512), Merkle-Delta CST,
 * SHA3-512 Merkle Inclusion Verification & Deterministic Goldilocks Receipt Commitment Checks.
 */

import { createHash } from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const GOLDILOCKS_PRIME = 18446744069414584321n; // 2^64 - 2^32 + 1
export const FIPS_203_ML_KEM_1024_CT_BYTES = 1568;
export const FIPS_204_ML_DSA_87_PK_BYTES = 2592;
export const FIPS_204_ML_DSA_87_SIG_BYTES = 4627;
export const FIPS_205_SLH_DSA_256S_PK_BYTES = 64;
export const FIPS_205_SLH_DSA_256S_SIG_BYTES = 29792;

/**
 * Decode either hex (with optional 0x prefix) or standard base64 string into Uint8Array.
 */
export function decodeKeyOrSigBytes(raw, expectedBytes) {
  if (raw instanceof Uint8Array) {
    return raw.length === expectedBytes ? raw : null;
  }
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const cleanHex = trimmed.startsWith('0x') ? trimmed.slice(2) : trimmed;
  if (cleanHex.length === expectedBytes * 2 && /^[0-9a-fA-F]+$/.test(cleanHex)) {
    return new Uint8Array(Buffer.from(cleanHex, 'hex'));
  }

  // Standard Base64
  if (/^[A-Za-z0-9+/=_-]+$/.test(trimmed)) {
    const buf = Buffer.from(trimmed, 'base64');
    if (buf.length === expectedBytes) {
      return new Uint8Array(buf);
    }
  }
  return null;
}

/**
 * Real cryptographic NIST FIPS 204 ML-DSA-87 verification using @noble/post-quantum.
 */
export function verifyMlDsa87Signature(message, signatureEncoded, publicKeyEncoded) {
  const sig = decodeKeyOrSigBytes(signatureEncoded, FIPS_204_ML_DSA_87_SIG_BYTES);
  const pk = decodeKeyOrSigBytes(publicKeyEncoded, FIPS_204_ML_DSA_87_PK_BYTES);
  if (!sig || !pk) {
    return { valid: false, reason: !pk ? 'INVALID_ML_DSA_87_PUBLIC_KEY_LEN' : 'INVALID_ML_DSA_87_SIG_LEN' };
  }
  const msgBytes = message instanceof Uint8Array ? message : new Uint8Array(Buffer.from(String(message ?? ''), 'utf8'));
  try {
    const ok = ml_dsa87.verify(sig, msgBytes, pk);
    return { valid: ok, reason: ok ? null : 'ML_DSA_87_SIGNATURE_INVALID' };
  } catch (err) {
    return { valid: false, reason: `ML_DSA_87_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}` };
  }
}

/**
 * Deterministic ML-DSA-87 test keygen + signing helper for reference bundles and unit tests.
 */
export function signMlDsa87Deterministic(message, seedByte = 0x42) {
  const seed = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) seed[i] = (seedByte + i * 13) & 0xff;
  const kp = ml_dsa87.keygen(seed);
  const msgBytes = message instanceof Uint8Array ? message : new Uint8Array(Buffer.from(String(message ?? ''), 'utf8'));
  const sig = ml_dsa87.sign(msgBytes, kp.secretKey);
  return {
    publicKeyB64: Buffer.from(kp.publicKey).toString('base64'),
    signatureB64: Buffer.from(sig).toString('base64'),
    signatureBytes: sig.length,
    publicKeyBytes: kp.publicKey.length,
  };
}

/**
 * Real cryptographic NIST FIPS 205 SLH-DSA-SHAKE-256s verification using @noble/post-quantum.
 */
export function verifySlhDsa256sSignature(message, signatureEncoded, publicKeyEncoded) {
  const sig = decodeKeyOrSigBytes(signatureEncoded, FIPS_205_SLH_DSA_256S_SIG_BYTES);
  const pk = decodeKeyOrSigBytes(publicKeyEncoded, FIPS_205_SLH_DSA_256S_PK_BYTES);
  if (!sig || !pk) {
    return { valid: false, reason: !pk ? 'INVALID_SLH_DSA_256S_PUBLIC_KEY_LEN' : 'INVALID_SLH_DSA_256S_SIG_LEN' };
  }
  const msgBytes = message instanceof Uint8Array ? message : new Uint8Array(Buffer.from(String(message ?? ''), 'utf8'));
  try {
    const ok = slh_dsa_shake_256s.verify(sig, msgBytes, pk);
    return { valid: ok, reason: ok ? null : 'SLH_DSA_256S_SIGNATURE_INVALID' };
  } catch (err) {
    return { valid: false, reason: `SLH_DSA_256S_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}` };
  }
}

/**
 * Compute real Node.js dual-family transcript digest (SHA-512 + SHA3-512).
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
 * Deterministic SHA3-512 commitment digest for a Goldilocks FRI STARK verification receipt.
 * Note: This verifies receipt integrity & parameter commitments (not full AIR polynomial folding).
 */
export function computeGoldilocksReceiptCommitment(zk) {
  const canonical = [
    'SYZYGY_GOLDILOCKS_FRI_RECEIPT_V1',
    String(zk?.fieldPrime ?? ''),
    String(zk?.friQueries ?? ''),
    String(zk?.soundnessBits ?? ''),
    String(zk?.traceCommitmentHex ?? '').toLowerCase(),
    String(zk?.friRootHex ?? '').toLowerCase(),
  ].join('|');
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
  if (typeof leafHex !== 'string' || !Array.isArray(pathSteps) || pathSteps.length === 0 || typeof expectedRootHex !== 'string') {
    return false;
  }
  if (!isHexOfByteLength(leafHex, 64) || !isHexOfByteLength(expectedRootHex, 64)) {
    return false;
  }
  let acc = leafHex.toLowerCase();
  for (const step of pathSteps) {
    if (!step || !isHexOfByteLength(step.siblingHex, 64)) return false;
    if (step.position !== 'left' && step.position !== 'right') return false;
    const sib = step.siblingHex.toLowerCase();
    const combined = step.position === 'left' ? `${sib}${acc}` : `${acc}${sib}`;
    acc = createHash('sha3-512').update(combined, 'utf8').digest('hex');
  }
  return acc === expectedRootHex.toLowerCase();
}

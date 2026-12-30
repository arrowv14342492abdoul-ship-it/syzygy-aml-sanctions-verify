/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module F (AML-026..AML-030): Real XXE-Safe goAML 5.x / FinCEN XML + SHA-512||SHA3-512 Court Vault,
 * REAL @noble/post-quantum FIPS 204 ML-DSA-87 + SHA3-512 Merkle Path + FIPS 205 SLH-DSA-SHAKE-256s
 * Verification (V5), ML-KEM-1024 HNDL Vault, Deterministic Goldilocks Receipt Commitment &
 * Aegis Volatile-PUF HSM Cryo-Tamper Bounds.
 */

import {
  FIPS_203_ML_KEM_1024_CT_BYTES,
  FIPS_204_ML_DSA_87_SIG_BYTES,
  FIPS_205_SLH_DSA_256S_SIG_BYTES,
  GOLDILOCKS_PRIME,
  computeDualFamilyDigests,
  computeGoldilocksReceiptCommitment,
  isHexOfByteLength,
  verifyMlDsa87Signature,
  verifySha3MerklePath,
  verifySlhDsa256sSignature,
} from '../crypto/dualPqcVerify.mjs';
import { parseGoAmlOrFinCenXml } from '../parsers/xmlSafeParser.mjs';
import { makeFinding } from './catalog.mjs';

export function evaluateModuleF(bundle) {
  const v = bundle.pqcVault ?? {};
  const findings = [];

  // AML-026: Real XXE-Hardened goAML 5.x / FinCEN XML Tree & SHA-512||SHA3-512 Exhibit Integrity Check
  let exhibitSha3Hex = null;
  {
    const sar = v.goAmlExhibit ?? {};
    const xml = String(sar.xmlPayload ?? '');
    const parsedXml = parseGoAmlOrFinCenXml(xml);
    const digests = computeDualFamilyDigests(xml);
    exhibitSha3Hex = digests.sha3_512Hex;
    const errs = [];
    if (!parsedXml.ok) errs.push(`INVALID_GOAML_OR_FINCEN_XML:${parsedXml.error}`);
    if (!isHexOfByteLength(sar.sha512Hex, 64) || sar.sha512Hex.toLowerCase() !== digests.sha512Hex) {
      errs.push('SHA512_EXHIBIT_TAMPER_DETECTED');
    }
    if (!isHexOfByteLength(sar.sha3_512Hex, 64) || sar.sha3_512Hex.toLowerCase() !== digests.sha3_512Hex) {
      errs.push('SHA3_512_EXHIBIT_TAMPER_DETECTED');
    }

    if (errs.length > 0) {
      findings.push(makeFinding('AML-026', 'FAIL', `Courtroom SAR exhibit integrity failed: ${errs.join(', ')}.`, { errs, expectedSha3Prefix: digests.sha3_512Hex.slice(0, 16) }));
    } else {
      findings.push(makeFinding('AML-026', 'PASS', `${parsedXml.schemaType} XML tree & dual-family SHA-512||SHA3-512 exhibit digest verified (${digests.sha3_512Hex.slice(0, 16)}...).`));
    }
  }

  // AML-027: REAL Cryptographic Two-Tier PQC Verification (@noble/post-quantum ML-DSA-87 + SHA3-512 Merkle + SLH-DSA-SHAKE-256s)
  {
    const sig = v.twoTierSigning ?? {};
    const errs = [];
    if (sig.inlineSigningMode === 'PER_TX_SLH_DSA_256S' || sig.inlineAlgorithm === 'SLH-DSA-256s') {
      errs.push('VETO_V5_PER_TX_SLH_DSA_HSM_SATURATION');
    }
    if (sig.inlineAlgorithm !== 'FIPS-204-ML-DSA-87' || Number(sig.inlineSignatureBytes) !== FIPS_204_ML_DSA_87_SIG_BYTES) {
      errs.push('INVALID_INLINE_ML_DSA_87_4627B');
    }
    if (
      sig.archivalAlgorithm !== 'FIPS-205-SLH-DSA-256s' ||
      Number(sig.archivalSignatureBytes) !== FIPS_205_SLH_DSA_256S_SIG_BYTES ||
      sig.archivalMode !== 'MERKLE_BATCHED_ARCHIVAL'
    ) {
      errs.push('INVALID_ARCHIVAL_MERKLE_SLH_DSA_256S_29792B');
    }

    // Real cryptographic ML-DSA-87 signature verification over exhibit SHA3-512 digest
    const signedInlineMsg = sig.inlineSignedDigestHex ?? exhibitSha3Hex;
    const mlRes = verifyMlDsa87Signature(signedInlineMsg, sig.inlineSignatureB64 ?? sig.inlineSignatureHex, sig.inlinePublicKeyB64 ?? sig.inlinePublicKeyHex);
    if (!mlRes.valid) {
      errs.push(`INLINE_ML_DSA_87_CRYPTO_VERIFY_FAILED:${mlRes.reason}`);
    }

    // Real SHA3-512 Merkle inclusion verification from exhibit leaf -> archival Merkle root
    const merkleRootHex = sig.archivalMerkleRootHex;
    const merklePath = sig.archivalMerklePath;
    const merkleOk = verifySha3MerklePath(exhibitSha3Hex, merklePath, merkleRootHex);
    if (!merkleOk) {
      errs.push('ARCHIVAL_SHA3_512_MERKLE_PATH_INVALID');
    }

    // Real cryptographic SLH-DSA-SHAKE-256s signature verification over archival Merkle root
    const slhRes = verifySlhDsa256sSignature(merkleRootHex, sig.archivalSignatureB64 ?? sig.archivalSignatureHex, sig.archivalPublicKeyB64 ?? sig.archivalPublicKeyHex);
    if (!slhRes.valid) {
      errs.push(`ARCHIVAL_SLH_DSA_256S_CRYPTO_VERIFY_FAILED:${slhRes.reason}`);
    }

    if (errs.length > 0) {
      findings.push(makeFinding('AML-027', 'FAIL', `Two-tier PQC cryptographic verification failed: ${errs.join(', ')}.`, { errs }));
    } else {
      findings.push(makeFinding('AML-027', 'PASS', 'Real @noble/post-quantum Two-Tier PQC verified: FIPS-204 ML-DSA-87 (4,627 B) + SHA3-512 Merkle inclusion + FIPS-205 SLH-DSA-SHAKE-256s (29,792 B).'));
    }
  }

  // AML-028: FIPS 203 ML-KEM-1024 HNDL Protection for SAR & Whistleblower Vaults (Real Ciphertext/Tag/IV Length Checks)
  {
    const kemAlg = String(v.kemAlgorithm ?? '');
    const kemCt = Number(v.kemCiphertextBytes ?? 0);
    const aead = String(v.aeadAlgorithm ?? '');
    const hasCtBytes = isHexOfByteLength(v.kemCiphertextHex, FIPS_203_ML_KEM_1024_CT_BYTES);
    const hasIv = isHexOfByteLength(v.aeadIvHex, 12);
    const hasTag = isHexOfByteLength(v.aeadTagHex, 16);
    if (
      kemAlg !== 'FIPS-203-ML-KEM-1024' ||
      kemCt !== FIPS_203_ML_KEM_1024_CT_BYTES ||
      aead !== 'AES-256-GCM' ||
      !hasCtBytes ||
      !hasIv ||
      !hasTag
    ) {
      findings.push(makeFinding('AML-028', 'FAIL', `HNDL archive envelope invalid (kem=${kemAlg || 'NONE'}, ctBytes=${kemCt}, validCtHex=${hasCtBytes}, validIv=${hasIv}, validTag=${hasTag}, aead=${aead || 'NONE'}). Require FIPS-203-ML-KEM-1024 (1,568 B hex) + AES-256-GCM (12 B IV + 16 B tag).`));
    } else {
      findings.push(makeFinding('AML-028', 'PASS', 'FIPS-203 ML-KEM-1024 (1,568 B ciphertext) + AES-256-GCM (12 B IV / 16 B tag) HNDL archive envelope verified.'));
    }
  }

  // AML-029: Deterministic Goldilocks 64-Query FRI STARK Receipt & SHA3-512 Commitment Verification
  // (Honest framing: verifies cryptographic SHA3-512 commitment over trace/FRI roots and parameter bounds — not an in-JS AIR prover)
  {
    const zk = v.goldilocksStarkProof ?? {};
    let fieldPrimeValid = false;
    try {
      fieldPrimeValid = BigInt(zk.fieldPrime ?? '0') === GOLDILOCKS_PRIME;
    } catch {
      fieldPrimeValid = false;
    }
    const errs = [];
    if (!fieldPrimeValid) errs.push('INVALID_GOLDILOCKS_PRIME');
    if (Number(zk.friQueries ?? 0) < 64) errs.push('FRI_QUERIES_UNDER_64');
    if (Number(zk.soundnessBits ?? 0) < 128) errs.push('SOUNDNESS_UNDER_128_BITS');
    if (!Number.isFinite(zk.verifyLatencyMs) || zk.verifyLatencyMs > 4.7) errs.push('VERIFY_LATENCY_GT_4_7MS');
    if (zk.trustedSetupRequired === true) errs.push('TRUSTED_SETUP_NOT_ALLOWED');
    if (!isHexOfByteLength(zk.traceCommitmentHex, 64)) errs.push('MISSING_TRACE_COMMITMENT_SHA3_512');
    if (!isHexOfByteLength(zk.friRootHex, 64)) errs.push('MISSING_FRI_ROOT_SHA3_512');
    const expectedCommitment = computeGoldilocksReceiptCommitment(zk);
    if (!isHexOfByteLength(zk.commitmentSha3_512Hex, 64) || zk.commitmentSha3_512Hex.toLowerCase() !== expectedCommitment) {
      errs.push('RECEIPT_COMMITMENT_SHA3_512_MISMATCH');
    }

    if (errs.length > 0) {
      findings.push(makeFinding('AML-029', 'FAIL', `Goldilocks FRI STARK receipt commitment failed: ${errs.join(', ')}.`, { errs }));
    } else {
      findings.push(makeFinding('AML-029', 'PASS', `Goldilocks 64-query FRI STARK receipt commitment verified (SHA3-512=${expectedCommitment.slice(0, 16)}..., p=2^64-2^32+1, ${zk.friQueries}q, ${zk.soundnessBits}-bit PQ soundness).`));
    }
  }

  // AML-030: Aegis Volatile-PUF HSM Custody, Threshold Refresh & Cryo-Tamper Bounds
  {
    const hsm = v.aegisHsm ?? {};
    const errs = [];
    if (Number(hsm.nvmRootSeedBytes ?? -1) !== 0) errs.push('PRIVATE_ROOT_SEED_IN_NVM_FORBIDDEN');
    if (Number(hsm.bchMinEntropyBits ?? 0) < 256) errs.push('BCH_PUF_MIN_ENTROPY_UNDER_256_BITS');
    if (!Number.isFinite(hsm.cryoZeroizationUs) || hsm.cryoZeroizationUs >= 18.4) errs.push('CRYO_TAMPER_ZEROIZATION_GE_18_4US');
    if (!Number.isFinite(hsm.thresholdRefreshSec) || hsm.thresholdRefreshSec > 60) errs.push('THRESHOLD_ZERO_SUM_REFRESH_GT_60S');
    if (hsm.duressCanaryEnabled !== true) errs.push('SILENT_DURESS_CANARY_MISSING');
    if (errs.length > 0) {
      findings.push(makeFinding('AML-030', 'FAIL', `Aegis volatile-PUF HSM custody bounds failed: ${errs.join(', ')}.`, { errs }));
    } else {
      findings.push(makeFinding('AML-030', 'PASS', `Aegis volatile-PUF HSM verified (0 B NVM root, ${hsm.bchMinEntropyBits} bits BCH entropy, ${hsm.cryoZeroizationUs} us < 18.4 us cryo-shunt, ${hsm.thresholdRefreshSec}s zero-sum refresh).`));
    }
  }

  return findings;
}

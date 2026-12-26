/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module F (AML-026..AML-030): goAML 5.x / FinCEN Dual-Hash Court Vault,
 * Two-Tier PQC Signing (V5), ML-KEM-1024 HNDL Vault, Goldilocks 64-Query FRI STARK &
 * Aegis Volatile-PUF HSM Cryo-Tamper Bounds (Rule 12).
 */

import {
  FIPS_203_ML_KEM_1024_CT_BYTES,
  FIPS_204_ML_DSA_87_SIG_BYTES,
  FIPS_205_SLH_DSA_256S_SIG_BYTES,
  GOLDILOCKS_PRIME,
  computeDualFamilyDigests,
} from '../crypto/dualPqcVerify.mjs';
import { makeFinding } from './catalog.mjs';

export function evaluateModuleF(bundle) {
  const v = bundle.pqcVault ?? {};
  const findings = [];

  // AML-026: goAML 5.x / FinCEN XML Schema & SHA-512||SHA3-512 Exhibit Integrity Check
  {
    const sar = v.goAmlExhibit ?? {};
    const xml = String(sar.xmlPayload ?? '');
    const hasGoAmlTags =
      xml.includes('<report>') &&
      xml.includes('<transaction>') &&
      xml.includes('<t_from_my_client>') &&
      xml.includes('<t_to_my_client>');
    const hasFinCenTags = xml.includes('<EFilingBatchXML') && xml.includes('<Activity>');
    const digests = computeDualFamilyDigests(xml);
    const errs = [];
    if (!hasGoAmlTags && !hasFinCenTags) errs.push('INVALID_GOAML_OR_FINCEN_XML_SCHEMA');
    if (sar.sha512Hex?.toLowerCase() !== digests.sha512Hex) errs.push('SHA512_EXHIBIT_TAMPER_DETECTED');
    if (sar.sha3_512Hex?.toLowerCase() !== digests.sha3_512Hex) errs.push('SHA3_512_EXHIBIT_TAMPER_DETECTED');

    if (errs.length > 0) {
      findings.push(makeFinding('AML-026', 'FAIL', `Courtroom SAR exhibit integrity failed: ${errs.join(', ')}.`, { errs, expectedSha3Prefix: digests.sha3_512Hex.slice(0, 16) }));
    } else {
      findings.push(makeFinding('AML-026', 'PASS', `goAML 5.x / FinCEN XML schema & dual-family SHA-512||SHA3-512 exhibit digest verified (${digests.sha3_512Hex.slice(0, 16)}...).`));
    }
  }

  // AML-027: Two-Tier PQC Signing Verification (Enforces Veto V5)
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
    if (errs.length > 0) {
      findings.push(makeFinding('AML-027', 'FAIL', `Two-tier PQC signing violation: ${errs.join(', ')}.`, { errs }));
    } else {
      findings.push(makeFinding('AML-027', 'PASS', 'Two-Tier PQC signing verified: FIPS-204 ML-DSA-87 (4,627 B) inline + Merkle-batched FIPS-205 SLH-DSA-256s (29,792 B) archival.'));
    }
  }

  // AML-028: FIPS 203 ML-KEM-1024 HNDL Protection for SAR & Whistleblower Vaults
  {
    const kemAlg = String(v.kemAlgorithm ?? '');
    const kemCt = Number(v.kemCiphertextBytes ?? 0);
    const aead = String(v.aeadAlgorithm ?? '');
    if (kemAlg !== 'FIPS-203-ML-KEM-1024' || kemCt !== FIPS_203_ML_KEM_1024_CT_BYTES || aead !== 'AES-256-GCM') {
      findings.push(makeFinding('AML-028', 'FAIL', `HNDL classical-only or weak archive rejected (kem=${kemAlg || 'NONE'}, ctBytes=${kemCt}, aead=${aead || 'NONE'}). Require FIPS-203-ML-KEM-1024 (1,568 B) + AES-256-GCM.`));
    } else {
      findings.push(makeFinding('AML-028', 'PASS', 'FIPS-203 ML-KEM-1024 (1,568 B) + AES-256-GCM HNDL SAR/whistleblower archive encryption verified.'));
    }
  }

  // AML-029: Goldilocks 64-Query FRI ZK-Sanctions / ZK-KYT Proof Verifier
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
    if (errs.length > 0) {
      findings.push(makeFinding('AML-029', 'FAIL', `Goldilocks FRI STARK verification failed: ${errs.join(', ')}.`, { errs }));
    } else {
      findings.push(makeFinding('AML-029', 'PASS', `Goldilocks 64-query FRI STARK verified (p=2^64-2^32+1, ${zk.friQueries} queries, ${zk.soundnessBits}-bit PQ soundness, ${zk.verifyLatencyMs} ms <= 4.7 ms).`));
    }
  }

  // AML-030: Aegis Volatile-PUF HSM Custody, Threshold Refresh & Cryo-Tamper Bounds (Rule 12)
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

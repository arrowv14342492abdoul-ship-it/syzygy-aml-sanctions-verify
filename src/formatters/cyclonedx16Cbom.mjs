/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Strict OWASP CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) Exporter.
 * Bundle-driven (never fabricates PQC assets when the audited bundle uses classical/weak algorithms)
 * and conforms strictly to CycloneDX 1.6 `bom-1.6.schema.json` (no non-schema keys inside
 * `algorithmProperties` / `protocolProperties`; custom metadata placed in `properties[]`).
 */

import crypto from 'node:crypto';

function classifyPrimitive(algName) {
  const s = String(algName || '').toUpperCase();
  if (s.includes('ML-KEM') || s.includes('KYBER')) return { primitive: 'kem', pqLevel: 5, oid: '2.16.840.1.101.3.4.4.3' };
  if (s.includes('ML-DSA-87')) return { primitive: 'signature', pqLevel: 5, oid: '2.16.840.1.101.3.4.3.19' };
  if (s.includes('SLH-DSA')) return { primitive: 'signature', pqLevel: 5, oid: '2.16.840.1.101.3.4.3.26' };
  if (s.includes('AES-256-GCM')) return { primitive: 'ae', pqLevel: 5, oid: '2.16.840.1.101.3.4.1.46' };
  if (s.includes('SHA3-512') || s.includes('SHA-512')) return { primitive: 'hash', pqLevel: 5, oid: '2.16.840.1.101.3.4.2.10' };
  if (s.includes('RSA') || s.includes('ECDSA')) return { primitive: 'signature', pqLevel: 0, oid: undefined };
  return { primitive: 'other', pqLevel: 0, oid: undefined };
}

export function toCycloneDx16Cbom(auditReport, bundle = {}) {
  const vault = bundle?.pqcVault ?? {};
  const signing = vault.twoTierSigning ?? {};
  const components = [];

  const addAlgoComponent = (bomRef, name, extraProps = []) => {
    if (!name || typeof name !== 'string') return;
    const meta = classifyPrimitive(name);
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name,
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: meta.primitive,
          parameterSetIdentifier: name,
          nistQuantumSecurityLevel: meta.pqLevel,
        },
        ...(meta.oid ? { oid: meta.oid } : {}),
      },
      ...(extraProps.length > 0 ? { properties: extraProps } : {}),
    });
  };

  if (signing.inlineAlgorithm) {
    addAlgoComponent('crypto:inline-signature', signing.inlineAlgorithm, [
      { name: 'syzygy:signing-mode', value: String(signing.inlineSigningMode ?? 'UNKNOWN') },
      { name: 'syzygy:signature-bytes', value: String(signing.inlineSignatureBytes ?? 0) },
      {
        name: 'syzygy:suite-classification',
        value: signing.inlineAlgorithm === 'FIPS-204-ML-DSA-87' ? 'NSA_CNSA_2_0_APPROVED' : 'NON_CNSA_2_0',
      },
    ]);
  }

  if (signing.archivalAlgorithm) {
    addAlgoComponent('crypto:archival-signature', signing.archivalAlgorithm, [
      { name: 'syzygy:archival-mode', value: String(signing.archivalMode ?? 'UNKNOWN') },
      { name: 'syzygy:signature-bytes', value: String(signing.archivalSignatureBytes ?? 0) },
      {
        name: 'syzygy:suite-classification',
        value: signing.archivalAlgorithm === 'FIPS-205-SLH-DSA-256s'
          ? 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0'
          : 'NON_STANDARD',
      },
    ]);
  }

  if (vault.kemAlgorithm) {
    addAlgoComponent('crypto:archive-kem', vault.kemAlgorithm, [
      { name: 'syzygy:ciphertext-bytes', value: String(vault.kemCiphertextBytes ?? 0) },
    ]);
  }

  if (vault.aeadAlgorithm) {
    addAlgoComponent('crypto:archive-aead', vault.aeadAlgorithm, []);
  }

  if (vault.goAmlExhibit?.sha512Hex || vault.goAmlExhibit?.sha3_512Hex) {
    addAlgoComponent('crypto:dual-hash-sha512-sha3-512', 'SHA-512||SHA3-512', [
      { name: 'syzygy:standards', value: 'FIPS-180-4+FIPS-202' },
    ]);
  }

  if (vault.goldilocksStarkProof?.fieldPrime) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:goldilocks-stark-fri-receipt',
      name: 'Goldilocks-FRI-STARK-Receipt',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'other',
          version: `Goldilocks-p=${String(vault.goldilocksStarkProof.fieldPrime)}`,
        },
      },
      properties: [
        { name: 'syzygy:fri-queries', value: String(vault.goldilocksStarkProof.friQueries ?? 0) },
        { name: 'syzygy:soundness-bits', value: String(vault.goldilocksStarkProof.soundnessBits ?? 0) },
        { name: 'syzygy:verification-scope', value: 'DETERMINISTIC_SHA3_512_RECEIPT_COMMITMENT' },
      ],
    });
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: auditReport.evaluatedAtIso,
      tools: {
        components: [
          {
            type: 'application',
            name: '@syzygy-pqc/aml-sanctions-verify',
            version: auditReport.toolVersion,
            licenses: [{ license: { id: 'Apache-2.0' } }],
          },
        ],
      },
      properties: [
        { name: 'syzygy:verdict', value: auditReport.verdict },
        { name: 'syzygy:profile', value: auditReport.profile },
        { name: 'syzygy:rulesEvaluated', value: String(auditReport.totalRules) },
        { name: 'syzygy:reportSha3_512', value: auditReport.reportDigests.sha3_512Hex },
      ],
    },
    components,
  };
}

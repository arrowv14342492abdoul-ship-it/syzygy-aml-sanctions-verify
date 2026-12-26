/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OWASP CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) Exporter
 * for FIPS 203 (ML-KEM-1024), FIPS 204 (ML-DSA-87), FIPS 205 (SLH-DSA-256s),
 * Goldilocks STARK FRI & SHA-512||SHA3-512 AML/FIU Vault Audits.
 */

export function toCycloneDx16Cbom(auditReport, bundle = {}) {
  const vault = bundle.pqcVault ?? {};
  const components = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:ml-dsa-87',
      name: 'ML-DSA-87',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'FIPS-204-ML-DSA-87',
          nistQuantumSecurityLevel: 5,
          signatureSizeBytes: 4627,
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:slh-dsa-shake-256s',
      name: 'SLH-DSA-SHAKE-256s',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'FIPS-205-SLH-DSA-SHAKE-256s',
          nistQuantumSecurityLevel: 5,
          signatureSizeBytes: 29792,
          executionMode: vault.archivalSigningMode ?? 'MERKLE_BATCHED_ARCHIVAL',
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:ml-kem-1024',
      name: vault.kemAlgorithm ?? 'FIPS-203-ML-KEM-1024',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'kem',
          parameterSetIdentifier: 'FIPS-203-ML-KEM-1024',
          nistQuantumSecurityLevel: 5,
          ciphertextSizeBytes: vault.kemCiphertextBytes ?? 1568,
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:dual-hash-sha512-sha3-512',
      name: 'SHA-512||SHA3-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: 'FIPS-180-4+FIPS-202',
          nistQuantumSecurityLevel: 5,
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:goldilocks-stark-fri',
      name: 'Goldilocks-64q-FRI-STARK',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'zero-knowledge-proof',
          version: 'Goldilocks-p=2^64-2^32+1',
          soundnessBits: 128,
        },
      },
    },
  ];

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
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

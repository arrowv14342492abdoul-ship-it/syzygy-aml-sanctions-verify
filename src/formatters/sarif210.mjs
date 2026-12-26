/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OASIS SARIF 2.1.0 Formatter for @syzygy-pqc/aml-sanctions-verify.
 */

export function toSarif210(auditReport, bundleUri = 'aml-bundle.json') {
  const rules = auditReport.findings.map((f) => ({
    id: f.ruleId,
    name: f.title,
    shortDescription: { text: f.title },
    fullDescription: { text: `${f.module} — ${f.statute}` },
    defaultConfiguration: {
      level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
    },
    properties: {
      module: f.module,
      severity: f.severity,
      statute: f.statute,
      vetoRef: f.vetoRef ?? null,
    },
  }));

  const results = auditReport.findings
    .filter((f) => f.status !== 'PASS')
    .map((f) => ({
      ruleId: f.ruleId,
      level: f.status === 'FAIL' ? 'error' : 'warning',
      message: { text: f.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: bundleUri },
          },
        },
      ],
      properties: {
        module: f.module,
        severity: f.severity,
        statute: f.statute,
        evidence: f.evidence ?? {},
      },
    }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/aml-sanctions-verify',
            version: auditReport.toolVersion,
            informationUri: 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-aml-sanctions-verify',
            rules,
          },
        },
        results,
        properties: {
          verdict: auditReport.verdict,
          profile: auditReport.profile,
          scorePct: auditReport.scorePct,
          passedCount: auditReport.passedCount,
          failedCount: auditReport.failedCount,
          warningCount: auditReport.warningCount,
          reportSha3_512Hex: auditReport.reportDigests.sha3_512Hex,
        },
      },
    ],
  };
}

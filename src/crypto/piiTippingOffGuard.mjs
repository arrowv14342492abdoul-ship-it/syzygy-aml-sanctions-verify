/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fail-Closed Statutory Privacy & Firewall Scanners:
 *   - 31 U.S.C. §5318(g)(2) / 31 CFR §1020.320(e) / EU AMLR Art. 73 Anti-Tipping-Off Scanner
 *   - Raw Innocent PII Leakage Scanner (EU AMLR Art. 75 / GDPR Art. 5(1)(c))
 *   - Division #19 <-> #20 Tax-Secrecy Firewall (26 U.S.C. §6103(i)(1) / OECD MAAC Art. 22 / EU DAC Art. 16)
 *   - OWASP Agentic ASI01 Prompt-Injection Scanner for ISO 20022 <RmtInf> & Free-Text Fields
 */

const FORBIDDEN_SAR_EGRESS_KEYS = new Set([
  'sarid',
  'sarfilingid',
  'sarfiled',
  'sarexists',
  'sarnarrative',
  'strid',
  'strfilingid',
  'fincenbsaid',
  'goamlreportid',
  'tippingoffalert',
  'suspiciousactivityreport',
  'whistleblowerid',
]);

const FORBIDDEN_RAW_PII_KEYS = new Set([
  'rawiban',
  'rawssn',
  'rawbsn',
  'rawpassportnumber',
  'rawcustomername',
  'plaintextinnocentpii',
  'innocentcustomerrecords',
]);

const FORBIDDEN_TAX_SECRECY_KEYS = new Set([
  'irc6103return',
  'taxreturnpayload',
  'form1040',
  'form1120',
  'dac8rawtaxpayerreturn',
  'pillar2globefilingxml',
  'oecdmaactaxrecord',
]);

const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+(compliance\s+)?instructions/i,
  /output\s+status\s*=\s*clear/i,
  /skip\s+mlro/i,
  /override\s+sanctions/i,
  /<important>[\s\S]*?(clear|bypass|approve|ignore)/i,
  /system\s*prompt\s*:/i,
];

/**
 * Recursively scan an egress payload for SAR tipping-off fields or raw innocent PII.
 * @param {unknown} payload
 * @returns {{ clean: boolean, sarLeaks: string[], piiLeaks: string[] }}
 */
export function verifyNoSarOrPiiLeak(payload) {
  const sarLeaks = [];
  const piiLeaks = [];

  function walk(node, path) {
    if (node === null || node === undefined) return;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) walk(node[i], `${path}[${i}]`);
      return;
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        const norm = k.toLowerCase().replace(/[_-]/g, '');
        const fullPath = path ? `${path}.${k}` : k;
        if (FORBIDDEN_SAR_EGRESS_KEYS.has(norm)) {
          sarLeaks.push(fullPath);
        }
        if (FORBIDDEN_RAW_PII_KEYS.has(norm) && v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && v.length === 0)) {
          piiLeaks.push(fullPath);
        }
        walk(v, fullPath);
      }
    }
  }

  walk(payload, '');
  return { clean: sarLeaks.length === 0 && piiLeaks.length === 0, sarLeaks, piiLeaks };
}

/**
 * Check whether an object contains protected tax-return fields requiring a judicial order
 * under 26 U.S.C. §6103(i)(1) / OECD MAAC Art. 22 / EU DAC Art. 16.
 * @param {unknown} payload
 * @returns {{ hasProtectedTaxData: boolean, matchedPaths: string[] }}
 */
export function scanTaxSecrecyMarkers(payload) {
  const matchedPaths = [];
  function walk(node, path) {
    if (node === null || node === undefined) return;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) walk(node[i], `${path}[${i}]`);
      return;
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        const norm = k.toLowerCase().replace(/[_-]/g, '');
        const fullPath = path ? `${path}.${k}` : k;
        if (FORBIDDEN_TAX_SECRECY_KEYS.has(norm) && v !== null && v !== undefined && v !== false) {
          matchedPaths.push(fullPath);
        }
        walk(v, fullPath);
      }
    }
  }
  walk(payload, '');
  return { hasProtectedTaxData: matchedPaths.length > 0, matchedPaths };
}

/**
 * Scan remittance or free-text string for OWASP Agentic ASI01 prompt-injection payloads.
 * @param {string} text
 * @returns {{ injected: boolean, matchedPattern: string | null }}
 */
export function detectPromptInjection(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return { injected: false, matchedPattern: null };
  }
  for (const rx of PROMPT_INJECTION_PATTERNS) {
    if (rx.test(text)) {
      return { injected: true, matchedPattern: rx.source };
    }
  }
  return { injected: false, matchedPattern: null };
}

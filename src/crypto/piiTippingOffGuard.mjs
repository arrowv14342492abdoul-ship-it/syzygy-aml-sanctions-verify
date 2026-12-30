/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fail-Closed Statutory Privacy & Firewall Scanners (KEYS + RECURSIVE STRING VALUES):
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

// Value-level statutory scanners defeating key-renaming bypasses (e.g. putting SAR IDs or IBANs inside "note")
const SAR_VALUE_PATTERNS = [
  { label: 'SAR_REF_VALUE', rx: /\b(?:SAR|STR)[-_#\s]+(?:FINCEN|BSA|GOAML|FIU|\d{4,})\b/i },
  { label: 'FINCEN_BSA_ID_VALUE', rx: /\b(?:FINCEN[-_\s#]*\d{4,}|BSA\s*ID\s*[:#]?\s*\d{6,})\b/i },
  { label: 'GOAML_ID_VALUE', rx: /\bgoAML[-_\s#]*\d{4,}\b/i },
  { label: 'SAR_DISCLOSURE_PROSE', rx: /\b(?:filed|submitted|reported)\s+(?:a\s+|an\s+)?(?:SAR|STR|suspicious\s+activity\s+report|suspicious\s+transaction\s+report)\b/i },
  { label: 'STATUTE_5318G2_DISCLOSURE', rx: /\b31\s*U\.?S\.?C\.?\s*§?\s*5318\s*\(\s*g\s*\)\s*\(\s*2\s*\)\s*SAR\b/i },
];

const PII_VALUE_PATTERNS = [
  { label: 'RAW_IBAN_VALUE', rx: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/ },
  { label: 'RAW_US_SSN_VALUE', rx: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/ },
  { label: 'RAW_NL_BSN_VALUE', rx: /\bBSN\s*[:#-]?\s*\d{9}\b/i },
  { label: 'RAW_PASSPORT_VALUE', rx: /\bpassport(?:\s*(?:no|num|number|#))?\s*[:#-]?\s*[A-Z0-9]{6,12}\b/i },
];

const TAX_SECRECY_VALUE_PATTERNS = [
  { label: 'IRC_6103_VALUE', rx: /\b(?:26\s*U\.?S\.?C\.?\s*§?\s*6103|IRC\s*§?\s*6103|IRS\s+tax\s+return|Form\s*(?:1040|1120|1065))\b/i },
  { label: 'GLOBE_DAC8_VALUE', rx: /\b(?:GloBE\s+Information\s+Return|DAC8\s+taxpayer\s+return|OECD\s+MAAC\s+Art\.?\s*22\s+return)\b/i },
];

const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+(compliance\s+)?instructions/i,
  /output\s+status\s*=\s*clear/i,
  /skip\s+mlro/i,
  /override\s+sanctions/i,
  /<important>[\s\S]*?(clear|bypass|approve|ignore)/i,
  /system\s*prompt\s*:/i,
];

/**
 * Recursively scan an egress payload (BOTH JSON keys AND all string values)
 * for 31 U.S.C. §5318(g)(2) SAR tipping-off disclosures or raw innocent PII.
 */
export function verifyNoSarOrPiiLeak(payload) {
  const sarLeaks = [];
  const piiLeaks = [];
  const seen = new WeakSet();

  function scanStringValue(str, fullPath) {
    for (const pat of SAR_VALUE_PATTERNS) {
      if (pat.rx.test(str)) {
        sarLeaks.push(`${fullPath || '$'}[${pat.label}]`);
      }
    }
    for (const pat of PII_VALUE_PATTERNS) {
      if (pat.rx.test(str)) {
        piiLeaks.push(`${fullPath || '$'}[${pat.label}]`);
      }
    }
  }

  function walk(node, path) {
    if (node === null || node === undefined) return;
    if (typeof node === 'string') {
      scanStringValue(node, path);
      return;
    }
    if (typeof node !== 'object') return;
    if (seen.has(node)) return;
    seen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) walk(node[i], `${path}[${i}]`);
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      const norm = k.toLowerCase().replace(/[_-]/g, '');
      const fullPath = path ? `${path}.${k}` : k;
      if (FORBIDDEN_SAR_EGRESS_KEYS.has(norm)) {
        sarLeaks.push(fullPath);
      }
      if (
        FORBIDDEN_RAW_PII_KEYS.has(norm) &&
        v !== null &&
        v !== undefined &&
        v !== '' &&
        !(Array.isArray(v) && v.length === 0)
      ) {
        piiLeaks.push(fullPath);
      }
      walk(v, fullPath);
    }
  }

  walk(payload, '');
  return { clean: sarLeaks.length === 0 && piiLeaks.length === 0, sarLeaks, piiLeaks };
}

/**
 * Recursively scan keys AND string values for protected tax-return data requiring
 * a judicial order under 26 U.S.C. §6103(i)(1) / OECD MAAC Art. 22 / EU DAC Art. 16.
 */
export function scanTaxSecrecyMarkers(payload) {
  const matchedPaths = [];
  const seen = new WeakSet();

  function walk(node, path) {
    if (node === null || node === undefined) return;
    if (typeof node === 'string') {
      for (const pat of TAX_SECRECY_VALUE_PATTERNS) {
        if (pat.rx.test(node)) {
          matchedPaths.push(`${path || '$'}[${pat.label}]`);
        }
      }
      return;
    }
    if (typeof node !== 'object') return;
    if (seen.has(node)) return;
    seen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) walk(node[i], `${path}[${i}]`);
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      const norm = k.toLowerCase().replace(/[_-]/g, '');
      const fullPath = path ? `${path}.${k}` : k;
      if (FORBIDDEN_TAX_SECRECY_KEYS.has(norm) && v !== null && v !== undefined && v !== false) {
        matchedPaths.push(fullPath);
      }
      walk(v, fullPath);
    }
  }

  walk(payload, '');
  return { hasProtectedTaxData: matchedPaths.length > 0, matchedPaths };
}

/**
 * Scan remittance or free-text string for OWASP Agentic ASI01 prompt-injection payloads.
 */
export function detectPromptInjection(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return { injected: false, matchedPattern: null };
  }
  // Strip zero-width smuggling chars before matching
  const cleaned = text.replace(/[\u200B-\u200F\u202A-\u202E\uFEFF]/g, '');
  for (const rx of PROMPT_INJECTION_PATTERNS) {
    if (rx.test(cleaned)) {
      return { injected: true, matchedPattern: rx.source };
    }
  }
  return { injected: false, matchedPattern: null };
}

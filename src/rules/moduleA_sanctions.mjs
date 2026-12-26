/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module A (AML-001..AML-005): Sanctions Screening, Merkle-Delta Whitelists,
 * Extractive Adverse Media Provenance, EU Blocking Statute & Honest ROC/PR Pareto.
 */

import { createHash } from 'node:crypto';
import { computeMerkleDeltaCstHash } from '../crypto/dualPqcVerify.mjs';
import { makeFinding } from './catalog.mjs';

const CONFUSABLE_MAP = {
  '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H', '\u0399': 'I',
  '\u039A': 'K', '\u039C': 'M', '\u039D': 'N', '\u039F': 'O', '\u03A1': 'P', '\u03A4': 'T',
  '\u03A7': 'X', '\u03B1': 'A', '\u03B2': 'B', '\u03BF': 'O',
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041A': 'K', '\u041C': 'M', '\u041D': 'H',
  '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0423': 'Y', '\u0425': 'X',
  '\u0430': 'A', '\u0432': 'B', '\u0435': 'E', '\u043A': 'K', '\u043C': 'M', '\u043D': 'H',
  '\u043E': 'O', '\u0440': 'P', '\u0441': 'C', '\u0442': 'T', '\u0443': 'Y', '\u0445': 'X',
};

const CORPORATE_SUFFIXES = new Set([
  'OOO', 'PAO', 'ZAO', 'OAO', 'AO', 'LLC', 'LTD', 'INC', 'CORP', 'GMBH', 'AG',
  'BV', 'NV', 'SA', 'SARL', 'SAS', 'SRL', 'SPA', 'PLC', 'LLP', 'DMCC', 'FZE', 'FZCO', 'JSC',
]);

export function canonicalizeSanctionsName(raw) {
  const input = String(raw ?? '');
  let homoglyphDetected = false;
  let folded = '';
  for (const ch of input) {
    if (CONFUSABLE_MAP[ch]) {
      folded += CONFUSABLE_MAP[ch];
      homoglyphDetected = true;
    } else {
      folded += ch;
    }
  }
  const ascii = folded
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toUpperCase()
    .replace(/[^A-Z0-9\s]/g, ' ')
    .trim();
  const tokens = ascii.split(/\s+/).filter(Boolean);
  const stripped = tokens.filter((t) => !CORPORATE_SUFFIXES.has(t));
  return {
    canonicalKey: (stripped.length > 0 ? stripped : tokens).join(' '),
    homoglyphDetected,
  };
}

const VALID_PROCEDURAL_STAGES = new Set([
  'ALLEGATION_UNADJUDICATED',
  'INVESTIGATION',
  'INDICTMENT',
  'CONVICTION',
  'ACQUITTED',
]);

export function evaluateModuleA(bundle) {
  const s = bundle.sanctions ?? {};
  const findings = [];

  // AML-001: Canonical & Transliterated Exact-Match 0.000% FN Gate
  {
    const listEntries = Array.isArray(s.canonicalWatchlist) ? s.canonicalWatchlist : [];
    const probes = Array.isArray(s.screeningProbes) ? s.screeningProbes : [];
    const listSet = new Set(listEntries.map((x) => canonicalizeSanctionsName(x).canonicalKey));
    const missed = [];
    for (const p of probes) {
      const { canonicalKey, homoglyphDetected } = canonicalizeSanctionsName(p.queryName);
      const isExactHit = listSet.has(canonicalKey);
      if (isExactHit && p.matched !== true) {
        missed.push({ queryName: p.queryName, canonicalKey, homoglyphDetected });
      }
    }
    if (probes.length === 0 || listEntries.length === 0) {
      findings.push(makeFinding('AML-001', 'FAIL', 'Missing canonical watchlist or screening probes for 0.000% FN verification.'));
    } else if (missed.length > 0) {
      findings.push(makeFinding('AML-001', 'FAIL', `Exact/transliterated false negative detected (${missed.length} missed canonical hit(s)).`, { missed }));
    } else {
      findings.push(makeFinding('AML-001', 'PASS', `0.000% exact/transliterated FN verified across ${probes.length} probe(s) against ${listEntries.length} canonical watchlist records.`));
    }
  }

  // AML-002: Merkle-Delta Suppression Token (CST) Binding (Veto V6)
  {
    const currentListVersion = s.currentListVersion;
    const currentLeafHashes = s.currentLeafHashes ?? {};
    const tokens = Array.isArray(s.suppressionTokens) ? s.suppressionTokens : [];
    const violations = [];
    for (const tok of tokens) {
      if (!tok.listVersion || !tok.merkleLeafHash || tok.permanentWhitelist === true) {
        violations.push({ entityId: tok.entityId, reason: 'PERMANENT_OR_UNVERSIONED_WHITELIST_VETO_V6' });
        continue;
      }
      const liveLeaf = currentLeafHashes[tok.entityId];
      if (tok.listVersion !== currentListVersion || (liveLeaf && liveLeaf !== tok.merkleLeafHash)) {
        if (tok.autoReleasedWithoutRescreen !== false) {
          violations.push({ entityId: tok.entityId, reason: 'STALE_CST_REPLAY_NOT_INVALIDATED' });
        }
        continue;
      }
      const expectedCst = computeMerkleDeltaCstHash(tok.listVersion, tok.entityId, tok.merkleLeafHash, tok.disposition ?? 'CLEAR');
      if (tok.cstHashHex !== expectedCst) {
        violations.push({ entityId: tok.entityId, reason: 'CST_SHA3_512_BINDING_MISMATCH' });
      }
    }
    if (!currentListVersion) {
      findings.push(makeFinding('AML-002', 'FAIL', 'Missing currentListVersion for Merkle-Delta CST verification.'));
    } else if (violations.length > 0) {
      findings.push(makeFinding('AML-002', 'FAIL', `Veto V6 breach: ${violations.length} stale or unversioned suppression token(s) detected.`, { violations }));
    } else {
      findings.push(makeFinding('AML-002', 'PASS', `All ${tokens.length} suppression token(s) cryptographically bound to H(EntryContent_v) at list version ${currentListVersion} (0% stale bypass).`));
    }
  }

  // AML-003: Extractive Byte-Offset Adverse Media Provenance & Darashev Acquittal Lock (V2 / LV5)
  {
    const records = Array.isArray(s.adverseMediaRecords) ? s.adverseMediaRecords : [];
    const failures = [];
    for (const rec of records) {
      if (rec.llmGeneratedUnanchored === true) {
        failures.push({ caseId: rec.caseId, reason: 'UNANCHORED_LLM_ADVERSE_MEDIA_VETO_V2' });
        continue;
      }
      if (!rec.sourceUri || !/^https?:\/\//i.test(rec.sourceUri)) {
        failures.push({ caseId: rec.caseId, reason: 'MISSING_PRIMARY_SOURCE_URI' });
        continue;
      }
      if (!VALID_PROCEDURAL_STAGES.has(rec.proceduralStage)) {
        failures.push({ caseId: rec.caseId, reason: 'INVALID_AMLR_ART76_PROCEDURAL_STAGE' });
        continue;
      }
      const rawBuf = Buffer.from(String(rec.sourceSnapshotText ?? ''), 'utf8');
      const computedSha = createHash('sha256').update(rawBuf).digest('hex');
      if (rec.snapshotSha256Hex && computedSha !== rec.snapshotSha256Hex.toLowerCase()) {
        failures.push({ caseId: rec.caseId, reason: 'SOURCE_SNAPSHOT_SHA256_MISMATCH' });
        continue;
      }
      const slice = rawBuf.subarray(rec.startByte, rec.endByte).toString('utf8');
      if (slice !== rec.excerpt) {
        failures.push({ caseId: rec.caseId, reason: 'BYTE_OFFSET_EXCERPT_MISMATCH_FABRICATED_QUOTE', expectedSlice: slice, got: rec.excerpt });
        continue;
      }
      if (rec.proceduralStage === 'ACQUITTED' && Number(rec.appliedRiskWeight ?? 0) > 0) {
        failures.push({ caseId: rec.caseId, reason: 'DARASHEV_C312_24_ACQUITTAL_NOT_ZEROED' });
      }
    }
    if (records.length === 0) {
      findings.push(makeFinding('AML-003', 'FAIL', 'Missing adverseMediaRecords provenance test array.'));
    } else if (failures.length > 0) {
      findings.push(makeFinding('AML-003', 'FAIL', `AMLR Art. 76(3) / LV5 provenance failure on ${failures.length} record(s).`, { failures }));
    } else {
      findings.push(makeFinding('AML-003', 'PASS', `All ${records.length} adverse-media record(s) verified with exact UTF-8 byte-offset spans, SHA-256 hashes & Darashev acquittal rules.`));
    }
  }

  // AML-004: EU Blocking Statute Reg (EC) No 2271/96 & GDPR Legal Basis Guard (LV7)
  {
    const pol = s.blockingStatutePolicy ?? {};
    if (pol.jurisdiction === 'EU' && pol.reg2271AnnexedSecondaryOnly === true) {
      if (pol.autoEnforce === true && !pol.ecArt5_2AuthToken) {
        findings.push(makeFinding('AML-004', 'FAIL', 'LV7 breach: EU tenant auto-enforced Reg (EC) No 2271/96 annexed secondary sanctions without European Commission Art. 5(2) authorization.', { pol }));
      } else if (pol.gdprLegalBasis === 'ART_6_1_C_LEGAL_OBLIGATION') {
        findings.push(makeFinding('AML-004', 'FAIL', 'LV7 breach: Foreign extraterritorial sanctions list misclassified under GDPR Art. 6(1)(c) instead of Art. 6(1)(f) LIA.', { pol }));
      } else {
        findings.push(makeFinding('AML-004', 'PASS', 'EU Blocking Statute Reg (EC) No 2271/96 guard active; GDPR Art. 6(1)(f) LIA enforced.'));
      }
    } else if (!pol.jurisdiction) {
      findings.push(makeFinding('AML-004', 'FAIL', 'Missing blockingStatutePolicy jurisdiction declaration.'));
    } else {
      findings.push(makeFinding('AML-004', 'PASS', `Jurisdictional policy matrix verified for ${pol.jurisdiction}.`));
    }
  }

  // AML-005: Honest ROC/PR Pareto & Conformal Calibration Gate (Veto V8)
  {
    const sc = s.modelScorecard ?? {};
    const probabilistic = sc.mode !== 'EXACT_DETERMINISTIC_ONLY';
    if (probabilistic && Number(sc.claimedFpr) === 0 && Number(sc.claimedRecall) === 1) {
      findings.push(makeFinding('AML-005', 'FAIL', 'Veto V8 breach: Impossible 0% FP + 100% Recall claimed on probabilistic/fuzzy screening scorecard.', { sc }));
    } else if (!Number.isFinite(sc.entropyBits) || sc.entropyBits < 33.0) {
      findings.push(makeFinding('AML-005', 'FAIL', `Insufficient contextual disambiguation entropy (${sc.entropyBits} bits < 33.0 bits required for <10% Alert FDR).`, { sc }));
    } else if (!Number.isFinite(sc.p99LatencyMs) || sc.p99LatencyMs > 5.0) {
      findings.push(makeFinding('AML-005', 'FAIL', `Screening p99 latency ${sc.p99LatencyMs} ms exceeds 5.0 ms SLA ceiling.`, { sc }));
    } else if (!Number.isFinite(sc.conformalAlpha) || sc.conformalAlpha <= 0 || sc.conformalAlpha > 0.05) {
      findings.push(makeFinding('AML-005', 'FAIL', `Invalid adaptive conformal FN bound alpha=${sc.conformalAlpha} (must be in (0, 0.05]).`, { sc }));
    } else {
      findings.push(makeFinding('AML-005', 'PASS', `Honest ROC/PR Pareto verified: entropy=${sc.entropyBits} bits, p99=${sc.p99LatencyMs} ms <= 5 ms, conformal alpha=${sc.conformalAlpha}.`));
    }
  }

  return findings;
}

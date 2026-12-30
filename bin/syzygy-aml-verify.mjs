#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJsonIdx = __syzArgv.indexOf('--json');
  const __syzJsonStdout =
    (__syzJsonIdx >= 0 && (__syzJsonIdx + 1 >= __syzArgv.length || __syzArgv[__syzJsonIdx + 1].startsWith('--'))) ||
    __syzArgv.some((a) => a === '--format=json' || a === '--format=sarif');
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJsonStdout && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({
        pkgSlug: 'aml-sanctions-verify',
        starterSkuId: 'syz-finint-tax-sandbox-mo',
        starterPriceLabel: '€399/mo',
        cliffSlug: 'eic-aml-genius-jan',
        quiet: __syzQuiet,
        jsonMode: __syzJsonStdout,
        exitCode: typeof code === 'number' ? code : 0,
      });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI for @syzygy-pqc/aml-sanctions-verify@1.1.0 (`syzygy-aml-verify`).
 * Commands: audit | selftest | rules | version
 * Exit codes: 0 (PASS), 2 (FAIL), 3 (WARN), 64 (CLI_USAGE_ERROR)
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import {
  RULES_CATALOG,
  TOOL_VERSION,
  VALID_PROFILES,
  auditAmlBundle,
  runSelfTest,
  toCycloneDx16Cbom,
  toSarif210,
} from '../src/index.mjs';

function printHelp() {
  console.log(`syzygy-aml-verify v${TOOL_VERSION} — Apache-2.0 Offline AML, Sanctions, UBO & Real Dual-PQC Verifier (30 Rules · 1 dep: @noble/post-quantum)

Usage:
  syzygy-aml-verify selftest
  syzygy-aml-verify rules [--json]
  syzygy-aml-verify version
  syzygy-aml-verify audit --bundle <path> [--profile <${VALID_PROFILES.join('|')}>] [--sarif <out>] [--cbom <out>] [--json [<out>]] [--strict] [--license <file>] [--quiet]
`);
}

function writeJsonFile(outPath, obj) {
  const abs = resolve(outPath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
}

function parseFlags(args) {
  const flags = { strict: false, jsonFlag: false };
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === '--strict' || tok === '--strict=true') {
      flags.strict = true;
    } else if (tok === '--strict=false') {
      flags.strict = false;
    } else if (tok === '--quiet') {
      flags.quiet = true;
    } else if (tok === '--license' && i + 1 < args.length) {
      flags.license = args[++i];
    } else if (tok === '--crl' && i + 1 < args.length) {
      flags.crl = args[++i];
    } else if (tok === '--json' && (i + 1 >= args.length || args[i + 1].startsWith('--'))) {
      flags.jsonFlag = true;
    } else if (tok === '--bundle' && i + 1 < args.length) {
      flags.bundle = args[++i];
    } else if (tok.startsWith('--bundle=')) {
      flags.bundle = tok.slice('--bundle='.length);
    } else if (tok === '--profile' && i + 1 < args.length) {
      flags.profile = args[++i];
    } else if (tok.startsWith('--profile=')) {
      flags.profile = tok.slice('--profile='.length);
    } else if (tok === '--sarif' && i + 1 < args.length) {
      flags.sarif = args[++i];
    } else if (tok.startsWith('--sarif=')) {
      flags.sarif = tok.slice('--sarif='.length);
    } else if (tok === '--cbom' && i + 1 < args.length) {
      flags.cbom = args[++i];
    } else if (tok.startsWith('--cbom=')) {
      flags.cbom = tok.slice('--cbom='.length);
    } else if (tok === '--json' && i + 1 < args.length) {
      flags.jsonOut = args[++i];
    } else if (tok === '--help' || tok === '-h') {
      flags.help = true;
    }
  }
  return flags;
}

const [, , cmd, ...rest] = process.argv;

if (!cmd || cmd === '--help' || cmd === '-h') {
  printHelp();
  process.exit(0);
}

if (cmd === 'version' || cmd === '--version' || cmd === '-v') {
  console.log(`@syzygy-pqc/aml-sanctions-verify@${TOOL_VERSION}`);
  process.exit(0);
}

if (cmd === 'rules') {
  const flags = parseFlags(rest);
  if (flags.jsonFlag) {
    console.log(JSON.stringify(RULES_CATALOG, null, 2));
  } else {
    for (const r of RULES_CATALOG) {
      console.log(`${r.ruleId} [${r.severity}] (${r.module}) — ${r.title}`);
    }
  }
  process.exit(0);
}

if (cmd === 'selftest') {
  const res = runSelfTest();
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 2);
}

if (cmd === 'audit') {
  const flags = parseFlags(rest);
  if (flags.help || !flags.bundle) {
    console.error('ERROR: --bundle <path> is required for `audit`.');
    printHelp();
    process.exit(64);
  }
  const profile = flags.profile ?? 'all';
  if (!VALID_PROFILES.includes(profile)) {
    console.error(`ERROR: Unsupported profile "${profile}". Valid: ${VALID_PROFILES.join(', ')}`);
    process.exit(64);
  }
  let bundle;
  try {
    bundle = JSON.parse(readFileSync(resolve(flags.bundle), 'utf8'));
  } catch (err) {
    console.error(`ERROR: Failed to parse bundle JSON: ${err.message}`);
    process.exit(64);
  }
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    console.error('ERROR: Bundle root must be a JSON object.');
    process.exit(64);
  }

  const report = auditAmlBundle(bundle, { profile, strict: flags.strict });
  if (flags.sarif) writeJsonFile(flags.sarif, toSarif210(report, flags.bundle));
  if (flags.cbom) writeJsonFile(flags.cbom, toCycloneDx16Cbom(report, bundle));
  if (flags.jsonOut) writeJsonFile(flags.jsonOut, report);

  if (flags.jsonFlag) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(
      `[syzygy-aml-verify v${TOOL_VERSION}] verdict=${report.verdict} profile=${report.profile} passed=${report.passedCount}/${report.totalRules} failed=${report.failedCount} score=${report.scorePct}%`,
    );
    for (const f of report.findings.filter((x) => x.status !== 'PASS')) {
      console.log(`  - ${f.ruleId} [${f.status}/${f.severity}]: ${f.message}`);
    }
  }
  process.exit(report.exitCode);
}

console.error(`ERROR: Unknown command "${cmd}".`);
printHelp();
process.exit(64);

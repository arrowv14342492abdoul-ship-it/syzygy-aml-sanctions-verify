# Contributing to `@syzygy-pqc/aml-sanctions-verify`

Thank you for contributing to SYZYGY's `€0 Forever` Apache-2.0 AML, Sanctions, UBO, TBML & Dual-PQC `goAML 5.x` courtroom verification suite.

## Non-Negotiable Engineering Invariants

1. **Zero Runtime Dependencies (`"dependencies": {}`):** Use Node.js built-in modules (`node:crypto`, `node:fs`, `node:path`) only so courts, prosecutors, regulators, and air-gapped bank validators can audit every line offline.
2. **100% Deterministic Rules:** Every rule (`AML-001`..`AML-030`) MUST be deterministic, reproducible across platforms, and free of unreviewed black-box LLM calls.
3. **Strict Privacy & Statutory Compliance:** Never submit real PII, live SAR/STR narratives, or restricted tax-return records in test fixtures. Use synthetic deterministic fixtures only.
4. **Testing:** Run `node --test test/amlSanctionsVerify.test.mjs` and `node bin/syzygy-aml-verify.mjs selftest` before submitting a pull request (`yarn test` / `yarn selftest`).
5. **Licensing:** All contributions are licensed under Apache-2.0.

# Security Policy — `@syzygy-pqc/aml-sanctions-verify`

- **Maintainers:** Syzygy Holdings B.V. (Netherlands · Standalone EU Entity · 100% EU ITAR-Free) & Syzygy Defense, Inc. (United States · Independent Standalone US Entity · Zero FOCI).
- **Cryptographic Floor:** `SHA-512 || SHA3-512` dual-family transcripts + `FIPS 203 ML-KEM-1024` (`1,568 B`) + `FIPS 204 ML-DSA-87` (`4,627 B`) + Merkle-batched `FIPS 205 SLH-DSA-256s` (`29,792 B`) + Goldilocks 64-query FRI STARK verification (`p = 2^64 - 2^32 + 1`).
- **Offline & Privacy Guarantee:** This verifier performs **zero** outbound network requests, **zero** telemetry uploads, and enforces strict fail-closed anti-tipping-off (`31 U.S.C. §5318(g)(2)` / `EU AMLR Art. 73`) and tax-secrecy (`26 U.S.C. §6103(i)(1)` / `OECD MAAC Art. 22` / `EU DAC Art. 16`) checks locally.
- **Reporting:** Report vulnerabilities privately via GitHub Security Advisories (`arrowv14342492abdoul-ship-it/syzygy-aml-sanctions-verify`) or `security@syzygy-pqc.eu`. Never include real customer PII or live SAR/STR filings in issue reports.

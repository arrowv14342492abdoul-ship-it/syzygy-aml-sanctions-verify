# Security Policy — `@syzygy-pqc/aml-sanctions-verify`

## Supported Versions
| Version | Supported | Runtime Dependencies |
| :--- | :---: | :--- |
| `1.1.x` | Yes | `1` (`@noble/post-quantum@^0.8.0`) |
| `1.0.x` | Upgrade to `1.1.x` | Metadata-only PQC checks replaced by real FIPS 204/205 verification in `1.1.0` |

## Cryptographic & Verification Guarantees (`v1.1.0`)
- **Real Portable Post-Quantum Signatures:** `AML-027` verifies NIST FIPS 204 `ML-DSA-87` (`4,627 B` signature, `2,592 B` public key) and NIST FIPS 205 `SLH-DSA-SHAKE-256s` (`29,792 B` signature, `64 B` public key) cryptographically via audited `@noble/post-quantum`, chained by real `SHA3-512` Merkle path verification.
- **Honest Verification Scope:** `AML-029` verifies deterministic `SHA3-512` cryptographic receipt commitments over Goldilocks FRI STARK trace/FRI roots and parameter bounds (it does not execute full AIR polynomial folding in JavaScript).
- **XXE & Deserialization Safety:** Built-in XML parsers (`parseIso20022Pacs008Xml`, `parseGoAmlOrFinCenXml`) strictly reject `<!DOCTYPE`, `<!ENTITY`, `SYSTEM`, `PUBLIC`, and files `> 2 MiB`.
- **Recursive Privacy & Statutory Firewall:** `AML-023` (`31 U.S.C. §5318(g)(2)`) and `AML-025` (`26 U.S.C. §6103`) scan both JSON keys and all string values recursively for SAR disclosures, IBANs, SSNs, BSNs, passports, and tax returns.
- **Offline Execution:** Zero outbound network calls during verification.

## Reporting a Vulnerability
Email `security@syzygy-pqc.eu` with reproduction steps, affected rule ID (`AML-001`..`AML-030`), and sample sanitized payload (never include real customer PII or live SAR data). Initial acknowledgement within 24 hours.

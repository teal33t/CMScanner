# Security Policy

## Authorized use

CMScanner is a security assessment tool intended for systems you own or have **explicit written permission** to test. Unauthorized scanning, brute-force attempts, or exploitation of systems is illegal and against this project's purpose.

This project does **not** ship exploit execution, webshell payloads, or attack automation. Detection and advisory mapping only.

## Reporting a vulnerability in CMScanner

Please use [GitHub Security Advisories](https://github.com/teal33t/CMScanner/security) for:

- Remote code execution in the scanner itself
- Command injection via CLI/URL/input handling
- Credential or secret leakage in reports/logs
- Supply-chain issues in packaging or CI

Do not open public issues for exploitable vulnerabilities in the scanner.

## Scope notes

- Findings produced by CMScanner are **advisory**. False positives and false negatives are possible.
- Always verify manually before acting on a finding.
- Signature datasets may lag current CMS releases.

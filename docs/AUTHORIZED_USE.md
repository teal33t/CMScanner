# Authorized Use

CMScanner is built for **defensive security work and authorized penetration tests**.

## You may use this tool when

- You own the target system, or
- You have **explicit written authorization** (scope, rules of engagement, dates), or
- You are testing a lab/CTF/local Docker fixture you control

## You must not

- Scan third-party systems without permission
- Use findings to exploit, deface, or extort
- Deploy the scanner as an unattended internet-wide crawler
- Strip the authorization notices from redistributed builds

## Operator checklist

1. Confirm scope in writing before scanning
2. Use `--rate-limit` to be a polite client
3. Prefer `--plugins small` or `none` unless you need inventory
4. Keep reports confidential; they often contain sensitive paths
5. Re-test after remediation with the same flags for comparability

## Legal

Unauthorized access to computer systems is a criminal offense in most jurisdictions. The authors assume no liability for misuse.

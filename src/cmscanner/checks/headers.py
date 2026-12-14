"""HTTP security header and TLS-related checks."""

from __future__ import annotations

from cmscanner.models import Finding, Severity, Target
from cmscanner.net import HttpClient

_EXPECTED = {
    "strict-transport-security": (Severity.MEDIUM, "Missing Strict-Transport-Security"),
    "content-security-policy": (Severity.MEDIUM, "Missing Content-Security-Policy"),
    "x-frame-options": (Severity.LOW, "Missing X-Frame-Options"),
    "x-content-type-options": (Severity.LOW, "Missing X-Content-Type-Options"),
    "referrer-policy": (Severity.LOW, "Missing Referrer-Policy"),
}


def check_headers(client: HttpClient, target: Target) -> list[Finding]:
    try:
        resp = client.get(target.url)
    except Exception:
        return []

    findings: list[Finding] = []
    for header, (severity, title) in _EXPECTED.items():
        value = resp.headers.get(header)
        if not value:
            # CSP/HSTS less relevant on plain HTTP.
            if target.scheme == "http" and header in {
                "strict-transport-security",
                "content-security-policy",
            }:
                continue
            findings.append(
                Finding(
                    title=title,
                    severity=severity,
                    url=resp.final_url,
                    confidence="high",
                    category="headers",
                    evidence=f"Response missing {header}",
                )
            )

    server = resp.headers.get("server", "")
    if server:
        findings.append(
            Finding(
                title="Server banner disclosed",
                severity=Severity.INFO,
                url=resp.final_url,
                confidence="high",
                category="headers",
                evidence=f"Server: {server}",
            )
        )
    powered = resp.headers.get("x-powered-by", "")
    if powered:
        findings.append(
            Finding(
                title="X-Powered-By disclosed",
                severity=Severity.LOW,
                url=resp.final_url,
                confidence="high",
                category="headers",
                evidence=f"X-Powered-By: {powered}",
            )
        )

    if target.scheme == "http":
        findings.append(
            Finding(
                title="Target served over HTTP (no TLS)",
                severity=Severity.MEDIUM,
                url=target.url,
                confidence="high",
                category="headers",
                evidence="Scheme is http",
            )
        )
    return findings

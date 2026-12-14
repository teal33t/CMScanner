"""Generic sensitive-file / misconfiguration exposure checks (CMS-agnostic)."""

from __future__ import annotations

from cmscanner.models import Finding, Severity, Target
from cmscanner.net import HttpClient

_CHECKS: list[tuple[str, Severity, str, tuple[str, ...]]] = [
    ("/.git/HEAD", Severity.HIGH, "Git repository exposed", ("ref:",)),
    ("/.env", Severity.CRITICAL, ".env file exposed", ("=",)),
    (
        "/.svn/entries",
        Severity.HIGH,
        "Subversion metadata exposed",
        (),
    ),
    ("/backup.sql", Severity.CRITICAL, "SQL backup exposed", ("CREATE TABLE", "INSERT INTO")),
    ("/dump.sql", Severity.CRITICAL, "SQL dump exposed", ("CREATE TABLE", "INSERT INTO")),
    ("/.DS_Store", Severity.MEDIUM, ".DS_Store exposed", ()),
    ("/phpinfo.php", Severity.MEDIUM, "phpinfo exposed", ("phpinfo", "PHP Version")),
    (
        "/server-status",
        Severity.MEDIUM,
        "Apache server-status exposed",
        ("Apache", "Server uptime"),
    ),
    ("/actuator/health", Severity.MEDIUM, "Spring actuator health exposed", ("status", "UP")),
    ("/xmlrpc.php", Severity.INFO, "xmlrpc.php present", ()),
]


def check_exposure(client: HttpClient, target: Target) -> list[Finding]:
    findings: list[Finding] = []
    for path, severity, title, must_contain in _CHECKS:
        try:
            resp = client.get(target.join(path))
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        body = resp.text
        if must_contain and not any(token.lower() in body.lower() for token in must_contain):
            # Avoid treating generic soft-404 HTML as a hit.
            if (
                resp.content_length < 40
                or ("<html" in body[:200].lower()
                and path not in {"/xmlrpc.php"})
            ):
                continue
            if path != "/xmlrpc.php":
                continue
        findings.append(
            Finding(
                title=title,
                severity=severity,
                url=resp.final_url,
                confidence="high" if must_contain else "medium",
                category="exposure",
                evidence=f"HTTP {resp.status_code}, {resp.content_length} bytes",
            )
        )
    return findings

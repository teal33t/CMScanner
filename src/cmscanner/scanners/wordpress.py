"""WordPress scanner: REST discovery, plugin/theme presence, version hints, misconfig."""

from __future__ import annotations

import re

from cmscanner.models import CMS, Finding, ScanConfig, Severity, Target
from cmscanner.net import HttpClient
from cmscanner.scanners.base import inventory_finding
from cmscanner.signatures.loader import SignatureStore


class WordPressScanner:
    cms = CMS.WORDPRESS

    def scan(
        self,
        client: HttpClient,
        target: Target,
        config: ScanConfig,
        signatures: SignatureStore,
    ) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._version(client, target))
        findings.extend(self._exposed_files(client, target))
        findings.extend(self._rest_users(client, target))
        if config.plugins_mode != "none":
            findings.extend(
                self._enumerate_components(client, target, config, signatures, "plugins")
            )
            findings.extend(
                self._enumerate_components(client, target, config, signatures, "themes")
            )
        return findings

    def _version(self, client: HttpClient, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        for path in ("/feed/", "/blog/feed/"):
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            match = re.search(r"https?://wordpress\.org/\?v=(\d+\.\d+(?:\.\d+)*)", resp.text)
            if match:
                findings.append(
                    Finding(
                        title=f"WordPress version {match.group(1)}",
                        severity=Severity.INFO,
                        cms=CMS.WORDPRESS,
                        version=match.group(1),
                        url=resp.final_url,
                        confidence="high",
                        category="inventory",
                        evidence="generator link in RSS feed",
                    )
                )
                break
        return findings

    def _exposed_files(self, client: HttpClient, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        checks = [
            ("/wp-config.php.bak", Severity.HIGH, "wp-config.php backup exposed"),
            ("/wp-config.php~", Severity.HIGH, "wp-config.php editor backup exposed"),
            ("/.wp-config.php.swp", Severity.MEDIUM, "wp-config.php swap file exposed"),
            ("/wp-content/debug.log", Severity.MEDIUM, "debug.log exposed"),
            ("/readme.html", Severity.LOW, "WordPress readme.html exposed"),
        ]
        for path, severity, title in checks:
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            body = resp.text[:2000].lower()
            if resp.status_code != 200:
                continue
            if path.endswith("readme.html") and "wordpress" not in body:
                continue
            if (
                "debug.log" in path
                and "php" not in body
                and "fatal" not in body
                and "warning" not in body
                and resp.content_length < 20
            ):
                continue
            if "wp-config" in path and "db_name" not in body and "table_prefix" not in body:
                continue
            findings.append(
                Finding(
                    title=title,
                    severity=severity,
                    cms=CMS.WORDPRESS,
                    url=resp.final_url,
                    confidence="medium",
                    category="exposure",
                    evidence=f"HTTP {resp.status_code}, {resp.content_length} bytes",
                )
            )
        return findings

    def _rest_users(self, client: HttpClient, target: Target) -> list[Finding]:
        try:
            resp = client.get(target.join("/wp-json/wp/v2/users?per_page=5"))
        except Exception:
            return []
        if resp.status_code != 200 or "slug" not in resp.text:
            return []
        return [
            Finding(
                title="WordPress user enumeration via REST API",
                severity=Severity.MEDIUM,
                cms=CMS.WORDPRESS,
                url=resp.final_url,
                confidence="high",
                category="exposure",
                evidence="wp-json/wp/v2/users returns public user list",
                references=("https://developer.wordpress.org/rest-api/reference/users/",),
            )
        ]

    def _enumerate_components(
        self,
        client: HttpClient,
        target: Target,
        config: ScanConfig,
        signatures: SignatureStore,
        kind: str,
    ) -> list[Finding]:
        names = signatures.names(CMS.WORDPRESS, kind, full=(config.plugins_mode == "full"))
        prefix = "/wp-content/plugins" if kind == "plugins" else "/wp-content/themes"
        findings: list[Finding] = []
        # Light fingerprinting: only probe top names (size bounded for speed).
        limit = 250 if config.plugins_mode == "small" else len(names)
        for name in names[:limit]:
            url = f"{prefix}/{name}/"
            try:
                resp = client.get(target.join(url))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            version = _guess_version(resp.text, name)
            findings.append(
                inventory_finding(CMS.WORDPRESS, name, kind.rstrip("s"), version, resp.final_url)
            )
            # Stop after a reasonable number of hits to avoid unbounded output.
            if len(findings) >= 25:
                break
        return findings


def _guess_version(body: str, name: str) -> str | None:
    patterns = [
        rf"{re.escape(name)}[^\n]{{0,40}}?ver=(\d+\.\d+(?:\.\d+)*)",
        r"Version:\s*(\d+\.\d+(?:\.\d+)*)",
        r"v(\d+\.\d+(?:\.\d+)*)",
    ]
    for pat in patterns:
        match = re.search(pat, body, re.I)
        if match:
            return match.group(1)
    return None

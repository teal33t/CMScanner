"""PrestaShop scanner: version, module inventory, install/config exposure."""

from __future__ import annotations

import re

from cmscanner.models import CMS, Finding, ScanConfig, Severity, Target
from cmscanner.net import HttpClient
from cmscanner.scanners.base import inventory_finding
from cmscanner.signatures.loader import SignatureStore


class PrestaShopScanner:
    cms = CMS.PRESTASHOP

    def scan(
        self,
        client: HttpClient,
        target: Target,
        config: ScanConfig,
        signatures: SignatureStore,
    ) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._version(client, target))
        findings.extend(self._exposure(client, target))
        if config.plugins_mode != "none":
            findings.extend(self._modules(client, target, config, signatures))
        return findings

    def _version(self, client: HttpClient, target: Target) -> list[Finding]:
        for path in ("/config/settings.inc.php", "/install/version", "/admin-dev/"):
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            match = re.search(r"(\d+\.\d+\.\d+)", resp.text[:400])
            if "settings" in path and "_PS_VERSION_" in resp.text and match:
                return [
                    Finding(
                        title=f"PrestaShop version {match.group(1)}",
                        severity=Severity.INFO,
                        cms=CMS.PRESTASHOP,
                        version=match.group(1),
                        url=resp.final_url,
                        confidence="medium",
                        category="inventory",
                        evidence=path,
                    )
                ]
            if path.endswith("version") and match:
                return [
                    Finding(
                        title=f"PrestaShop version {match.group(1)}",
                        severity=Severity.INFO,
                        cms=CMS.PRESTASHOP,
                        version=match.group(1),
                        url=resp.final_url,
                        confidence="high",
                        category="inventory",
                        evidence="/install/version",
                    )
                ]
        return []

    def _exposure(self, client: HttpClient, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        checks = [
            ("/install/", Severity.HIGH, "PrestaShop installer reachable"),
            ("/config/settings.inc.php", Severity.CRITICAL, "PrestaShop settings.inc.php exposed"),
            ("/config/config.inc.php", Severity.HIGH, "PrestaShop config.inc.php exposed"),
            ("/app/config/parameters.php", Severity.CRITICAL, "PrestaShop parameters.php exposed"),
            ("/admin-dev/", Severity.MEDIUM, "PrestaShop default admin path present"),
            ("/error_log", Severity.LOW, "error_log exposed"),
        ]
        for path, severity, title in checks:
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            body = resp.text[:3000]
            if (
                path.endswith(".php")
                and "_PS_" not in body
                and "DB_" not in body
                and "database" not in body.lower()
            ):
                continue
            if (
                path == "/install/"
                and "prestashop" not in body.lower()
                and "install" not in body.lower()
            ):
                continue
            findings.append(
                Finding(
                    title=title,
                    severity=severity,
                    cms=CMS.PRESTASHOP,
                    url=resp.final_url,
                    confidence="high" if "config" in path or "parameter" in path else "medium",
                    category="exposure",
                    evidence=f"HTTP {resp.status_code}, {resp.content_length} bytes",
                )
            )
        return findings

    def _modules(
        self,
        client: HttpClient,
        target: Target,
        config: ScanConfig,
        signatures: SignatureStore,
    ) -> list[Finding]:
        names = signatures.names(CMS.PRESTASHOP, "modules", full=(config.plugins_mode == "full"))
        findings: list[Finding] = []
        limit = 80 if config.plugins_mode == "small" else len(names)
        for name in names[:limit]:
            for prefix in ("/modules/", "/themes/*/modules/", "/override/modules/"):
                if "*" in prefix:
                    continue
                url = f"{prefix}{name}/"
                try:
                    resp = client.get(target.join(url))
                except Exception:
                    continue
                if resp.status_code in {200, 403}:
                    findings.append(
                        inventory_finding(
                            CMS.PRESTASHOP, name, "module", None, resp.final_url, "medium"
                        )
                    )
                    break
            if len(findings) >= 15:
                break
        return findings

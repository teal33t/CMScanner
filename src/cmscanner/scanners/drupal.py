"""Drupal scanner."""

from __future__ import annotations

import re

from cmscanner.models import CMS, Finding, ScanConfig, Severity, Target
from cmscanner.net import HttpClient
from cmscanner.scanners.base import inventory_finding
from cmscanner.signatures.loader import SignatureStore


class DrupalScanner:
    cms = CMS.DRUPAL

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
        for path in ("/CHANGELOG.txt", "/core/CHANGELOG.txt", "/core/lib/Drupal.php"):
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            version = None
            match = re.search(r"Drupal\s+(\d+\.\d+(?:\.\d+)*)", resp.text[:800])
            if match:
                version = match.group(1)
            if version:
                return [
                    Finding(
                        title=f"Drupal version {version}",
                        severity=Severity.INFO,
                        cms=CMS.DRUPAL,
                        version=version,
                        url=resp.final_url,
                        confidence="medium",
                        category="inventory",
                        evidence=path,
                    )
                ]
        return []

    def _exposure(self, client: HttpClient, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        checks = [
            ("/sites/default/settings.php", Severity.HIGH, "Drupal settings.php exposed"),
            ("/sites/default/default.settings.php", Severity.LOW, "default.settings.php exposed"),
            ("/README.md", Severity.LOW, "Drupal README exposed"),
            ("/core/install.php", Severity.LOW, "Drupal install.php reachable"),
            ("/xmlrpc.php", Severity.INFO, "Drupal xmlrpc.php present"),
        ]
        for path, severity, title in checks:
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if path.endswith("settings.php") and not path.endswith("default.settings.php"):
                if resp.status_code == 200 and (
                    "$databases" in resp.text or "DB_NAME" in resp.text
                ):
                    findings.append(
                        Finding(
                            title=title,
                            severity=severity,
                            cms=CMS.DRUPAL,
                            url=resp.final_url,
                            confidence="high",
                            category="exposure",
                        )
                    )
                continue
            if resp.status_code == 200:
                if path.endswith("README.md") and "drupal" not in resp.text.lower():
                    continue
                findings.append(
                    Finding(
                        title=title,
                        severity=severity,
                        cms=CMS.DRUPAL,
                        url=resp.final_url,
                        confidence="medium",
                        category="exposure" if severity.rank >= Severity.LOW.rank else "inventory",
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
        names = signatures.names(CMS.DRUPAL, "projects", full=(config.plugins_mode == "full"))
        findings: list[Finding] = []
        limit = 150 if config.plugins_mode == "small" else len(names)
        for name in names[:limit]:
            for prefix in ("/modules/contrib/", "/modules/custom/", "/themes/contrib/"):
                url = f"{prefix}{name}/"
                try:
                    resp = client.get(target.join(url))
                except Exception:
                    continue
                if resp.status_code == 200:
                    findings.append(
                        inventory_finding(CMS.DRUPAL, name, "project", None, resp.final_url, "low")
                    )
                    break
            if len(findings) >= 20:
                break
        return findings

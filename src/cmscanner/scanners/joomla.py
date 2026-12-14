"""Joomla scanner."""

from __future__ import annotations

import re

from cmscanner.models import CMS, Finding, ScanConfig, Severity, Target
from cmscanner.net import HttpClient
from cmscanner.scanners.base import inventory_finding
from cmscanner.signatures.loader import SignatureStore


class JoomlaScanner:
    cms = CMS.JOOMLA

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
            findings.extend(self._components(client, target, config, signatures))
        return findings

    def _version(self, client: HttpClient, target: Target) -> list[Finding]:
        try:
            resp = client.get(target.join("/administrator/manifests/files/joomla.xml"))
        except Exception:
            return []
        if resp.status_code != 200:
            return []
        match = re.search(r"<version>(\d+\.\d+(?:\.\d+)*)</version>", resp.text)
        if not match:
            return []
        return [
            Finding(
                title=f"Joomla version {match.group(1)}",
                severity=Severity.INFO,
                cms=CMS.JOOMLA,
                version=match.group(1),
                url=resp.final_url,
                confidence="high",
                category="inventory",
                evidence="joomla.xml version tag",
            )
        ]

    def _exposure(self, client: HttpClient, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        checks = [
            ("/configuration.php", Severity.CRITICAL, "Joomla configuration.php readable"),
            ("/administrator/", Severity.INFO, "Joomla administrator entrypoint"),
            ("/error.php", Severity.LOW, "Joomla error.php present"),
        ]
        for path, severity, title in checks:
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if path.endswith("configuration.php"):
                if resp.status_code == 200 and ("$db" in resp.text or "JConfig" in resp.text):
                    findings.append(
                        Finding(
                            title=title,
                            severity=severity,
                            cms=CMS.JOOMLA,
                            url=resp.final_url,
                            confidence="high",
                            category="exposure",
                            evidence="configuration.php content exposed",
                        )
                    )
                continue
            if resp.status_code == 200:
                findings.append(
                    Finding(
                        title=title,
                        severity=severity,
                        cms=CMS.JOOMLA,
                        url=resp.final_url,
                        confidence="medium",
                        category="exposure" if severity is not Severity.INFO else "inventory",
                    )
                )
        return findings

    def _components(
        self,
        client: HttpClient,
        target: Target,
        config: ScanConfig,
        signatures: SignatureStore,
    ) -> list[Finding]:
        names = signatures.names(CMS.JOOMLA, "extensions", full=(config.plugins_mode == "full"))
        findings: list[Finding] = []
        limit = 200 if config.plugins_mode == "small" else len(names)
        for name in names[:limit]:
            for prefix in ("/components/", "/modules/", "/plugins/"):
                url = f"{prefix}{name}/"
                try:
                    resp = client.get(target.join(url))
                except Exception:
                    continue
                if resp.status_code == 200:
                    findings.append(
                        inventory_finding(
                            CMS.JOOMLA, name, "extension", None, resp.final_url, "low"
                        )
                    )
                    break
            if len(findings) >= 20:
                break
        return findings

"""Moodle scanner."""

from __future__ import annotations

import re

from cmscanner.models import CMS, Finding, ScanConfig, Severity, Target
from cmscanner.net import HttpClient
from cmscanner.scanners.base import inventory_finding
from cmscanner.signatures.loader import SignatureStore


class MoodleScanner:
    cms = CMS.MOODLE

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
            findings.extend(self._plugins(client, target, config, signatures))
        return findings

    def _version(self, client: HttpClient, target: Target) -> list[Finding]:
        for path in ("/lib/upgrade.txt", "/version.php", "/admin/cli/checks.php"):
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            match = re.search(r"\$release\s*=\s*'Moodle\s+(\d+\.\d+(?:\.\d+)*)", resp.text)
            if not match:
                match = re.search(r"Moodle\s+(\d+\.\d+(?:\.\d+)*)", resp.text[:500])
            if match:
                return [
                    Finding(
                        title=f"Moodle version {match.group(1)}",
                        severity=Severity.INFO,
                        cms=CMS.MOODLE,
                        version=match.group(1),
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
            ("/config.php", Severity.CRITICAL, "Moodle config.php exposed"),
            ("/config-dist.php", Severity.MEDIUM, "Moodle config-dist.php exposed"),
            ("/install.php", Severity.LOW, "Moodle install.php reachable"),
            ("/admin/cli/install.php", Severity.MEDIUM, "Moodle CLI installer reachable"),
        ]
        for path, severity, title in checks:
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            if path == "/config.php" and "require_once" not in resp.text and "CFG" not in resp.text:
                continue
            findings.append(
                Finding(
                    title=title,
                    severity=severity,
                    cms=CMS.MOODLE,
                    url=resp.final_url,
                    confidence="medium",
                    category="exposure",
                )
            )
        return findings

    def _plugins(
        self,
        client: HttpClient,
        target: Target,
        config: ScanConfig,
        signatures: SignatureStore,
    ) -> list[Finding]:
        names = signatures.names(CMS.MOODLE, "plugins", full=(config.plugins_mode == "full"))
        findings: list[Finding] = []
        limit = 100 if config.plugins_mode == "small" else len(names)
        for name in names[:limit]:
            for prefix in ("/mod/", "/blocks/", "/local/", "/course/format/"):
                url = f"{prefix}{name}/"
                try:
                    resp = client.get(target.join(url))
                except Exception:
                    continue
                if resp.status_code == 200:
                    findings.append(
                        inventory_finding(CMS.MOODLE, name, "plugin", None, resp.final_url, "low")
                    )
                    break
            if len(findings) >= 15:
                break
        return findings

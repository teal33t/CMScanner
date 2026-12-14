"""Ghost scanner: theme/integration inventory, version hints, admin/API exposure."""

from __future__ import annotations

import json
import re

from cmscanner.models import CMS, Finding, ScanConfig, Severity, Target
from cmscanner.net import HttpClient
from cmscanner.scanners.base import inventory_finding
from cmscanner.signatures.loader import SignatureStore


class GhostScanner:
    cms = CMS.GHOST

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
            findings.extend(self._themes(client, target, config, signatures))
            findings.extend(self._integrations(client, target, config, signatures))
        return findings

    def _version(self, client: HttpClient, target: Target) -> list[Finding]:
        for path in ("/ghost/api/admin/site/", "/ghost/api/content/site/"):
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            version = None
            try:
                payload = json.loads(resp.text)
                if isinstance(payload, dict):
                    version = payload.get("version")
                    if not version:
                        site = payload.get("site") or payload.get("data") or {}
                        if isinstance(site, dict):
                            version = site.get("version")
            except json.JSONDecodeError:
                match = re.search(r'"version"\s*:\s*"(\d+\.\d+(?:\.\d+)*)"', resp.text)
                version = match.group(1) if match else None
            if version:
                return [
                    Finding(
                        title=f"Ghost version {version}",
                        severity=Severity.INFO,
                        cms=CMS.GHOST,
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
            ("/ghost/", Severity.INFO, "Ghost admin panel present"),
            ("/ghost/api/admin/site/", Severity.LOW, "Ghost admin API reachable"),
            ("/.ghost.json", Severity.MEDIUM, "Ghost config file exposed"),
            ("/content/themes/", Severity.LOW, "Ghost themes directory listing"),
            ("/members/", Severity.INFO, "Ghost members area present"),
        ]
        for path, severity, title in checks:
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            body = resp.text[:2000].lower()
            if path == "/ghost/" and "ghost" not in body and "sign in" not in body:
                continue
            if path == "/.ghost.json" and "url" not in body and "database" not in body:
                continue
            findings.append(
                Finding(
                    title=title,
                    severity=severity,
                    cms=CMS.GHOST,
                    url=resp.final_url,
                    confidence="medium",
                    category="exposure" if severity.rank >= Severity.LOW.rank else "inventory",
                    evidence=f"HTTP {resp.status_code}",
                )
            )
        return findings

    def _themes(
        self,
        client: HttpClient,
        target: Target,
        config: ScanConfig,
        signatures: SignatureStore,
    ) -> list[Finding]:
        names = signatures.names(CMS.GHOST, "themes", full=(config.plugins_mode == "full"))
        findings: list[Finding] = []
        limit = 50 if config.plugins_mode == "small" else len(names)
        for name in names[:limit]:
            url = f"/content/themes/{name}/"
            try:
                resp = client.get(target.join(url))
            except Exception:
                continue
            if resp.status_code in {200, 403}:
                findings.append(
                    inventory_finding(CMS.GHOST, name, "theme", None, resp.final_url, "medium")
                )
            if len(findings) >= 10:
                break
        return findings

    def _integrations(
        self,
        client: HttpClient,
        target: Target,
        config: ScanConfig,
        signatures: SignatureStore,
    ) -> list[Finding]:
        names = signatures.names(CMS.GHOST, "integrations", full=(config.plugins_mode == "full"))
        findings: list[Finding] = []
        body_blob = ""
        try:
            home = client.get(target.url)
            body_blob = home.text
        except Exception:
            pass
        for name in names[: (100 if config.plugins_mode == "small" else len(names))]:
            if re.search(rf"\b{re.escape(name)}\b", body_blob, re.I):
                findings.append(
                    inventory_finding(CMS.GHOST, name, "integration", None, target.url, "low")
                )
            if len(findings) >= 8:
                break
        return findings

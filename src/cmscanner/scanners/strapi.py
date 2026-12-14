"""Strapi scanner: version, plugin inventory, admin/API exposure."""

from __future__ import annotations

import json
import re

from cmscanner.models import CMS, Finding, ScanConfig, Severity, Target
from cmscanner.net import HttpClient
from cmscanner.scanners.base import inventory_finding
from cmscanner.signatures.loader import SignatureStore


class StrapiScanner:
    cms = CMS.STRAPI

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
        for path in ("/api", "/admin", "/_health"):
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            version = None
            try:
                payload = json.loads(resp.text)
                version = payload.get("version") or (payload.get("data") or {}).get("version")
            except json.JSONDecodeError:
                match = re.search(r'"version"\s*:\s*"(\d+\.\d+(?:\.\d+)*)"', resp.text)
                version = match.group(1) if match else None
            if version:
                return [
                    Finding(
                        title=f"Strapi version {version}",
                        severity=Severity.INFO,
                        cms=CMS.STRAPI,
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
            ("/admin", Severity.INFO, "Strapi admin panel present"),
            ("/api", Severity.INFO, "Strapi REST API root present"),
            ("/documentation", Severity.MEDIUM, "Swagger documentation exposed"),
            ("/documentation/v1.0.0", Severity.MEDIUM, "Swagger v1 docs exposed"),
            ("/admin/init", Severity.LOW, "Strapi admin init endpoint"),
            ("/api/users", Severity.MEDIUM, "Users API reachable"),
            ("/api/users-permissions/roles", Severity.MEDIUM, "Roles API reachable"),
            (
                "/content-type-builder/content-types",
                Severity.HIGH,
                "Content-type builder API reachable",
            ),
            ("/.env", Severity.CRITICAL, "Strapi .env exposed"),
        ]
        for path, severity, title in checks:
            try:
                resp = client.get(target.join(path))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            body = resp.text[:2500].lower()
            if (
                path == "/.env"
                and "strapi" not in body
                and "database" not in body
                and "app_key" not in body
            ):
                continue
            if (
                path in {"/api", "/admin"}
                and "strapi" not in body
                and "html" not in body
                and resp.content_length < 20
            ):
                continue
            findings.append(
                Finding(
                    title=title,
                    severity=severity,
                    cms=CMS.STRAPI,
                    url=resp.final_url,
                    confidence="medium",
                    category="exposure" if severity.rank >= Severity.LOW.rank else "inventory",
                    evidence=f"HTTP {resp.status_code}",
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
        names = signatures.names(CMS.STRAPI, "plugins", full=(config.plugins_mode == "full"))
        findings: list[Finding] = []
        # Strapi plugins are not always URL-addressable; look for API namespaces + homepage hints.
        blob = ""
        for path in ("/admin", "/api", "/"):
            try:
                resp = client.get(target.join(path))
                if resp.status_code == 200:
                    blob += "\n" + resp.text
            except Exception:
                continue
        limit = 80 if config.plugins_mode == "small" else len(names)
        for name in names[:limit]:
            if re.search(rf"\b{re.escape(name)}\b", blob, re.I):
                findings.append(
                    inventory_finding(CMS.STRAPI, name, "plugin", None, target.url, "low")
                )
            if len(findings) >= 12:
                break
        return findings

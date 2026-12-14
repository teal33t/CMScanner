"""Shared scanner protocol and helpers."""

from __future__ import annotations

from typing import Protocol

from cmscanner.models import CMS, Finding, ScanConfig, Severity, Target
from cmscanner.net import HttpClient
from cmscanner.signatures.loader import SignatureStore


class Scanner(Protocol):
    cms: CMS

    def scan(
        self,
        client: HttpClient,
        target: Target,
        config: ScanConfig,
        signatures: SignatureStore,
    ) -> list[Finding]: ...


def inventory_finding(
    cms: CMS,
    component: str,
    kind: str,
    version: str | None,
    url: str,
    confidence: str = "medium",
) -> Finding:
    return Finding(
        title=f"{cms.value} {kind}: {component}",
        severity=Severity.INFO,
        cms=cms,
        component=component,
        version=version,
        url=url,
        confidence=confidence,
        category="inventory",
        evidence=f"Detected {kind} path/signature at {url}",
    )

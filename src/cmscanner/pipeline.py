"""Scan orchestration — pure functions over injected clients and config."""

from __future__ import annotations

import time

from cmscanner.checks import check_exposure, check_headers
from cmscanner.detect import detect_cms
from cmscanner.models import Finding, ScanConfig, ScanResult, Severity, Target, utcnow_iso
from cmscanner.net import HttpClient, NetworkError
from cmscanner.scanners import SCANNERS
from cmscanner.signatures import SignatureStore, default_store

__all__ = ["run_scan"]


def run_scan(
    target: Target | str,
    config: ScanConfig | None = None,
    *,
    signatures: SignatureStore | None = None,
    client: HttpClient | None = None,
) -> ScanResult:
    if isinstance(target, str):
        target = Target.parse(target)
    config = config or ScanConfig()
    store = signatures or default_store()
    t0 = time.perf_counter()
    owns_client = client is None
    client = client or HttpClient(config)
    result = ScanResult(target=target, started_at=utcnow_iso())

    try:
        detection = detect_cms(client, target, config)
        result.cms = detection.cms
        result.cms_version = detection.version
        for finding in detection.to_findings():
            result.add(finding)

        if config.check_headers:
            result.findings.extend(check_headers(client, target))

        if config.check_exposure:
            result.findings.extend(check_exposure(client, target))

        scanner = SCANNERS.get(result.cms)
        if scanner is not None:
            try:
                result.findings.extend(scanner.scan(client, target, config, store))
            except NetworkError as exc:
                result.add(
                    Finding(
                        title="Scanner aborted on network error",
                        severity=Severity.MEDIUM,
                        cms=result.cms,
                        category="error",
                        evidence=str(exc),
                        confidence="high",
                    )
                )
        else:
            result.add(
                Finding(
                    title="No CMS-specific scanner executed",
                    severity=Severity.INFO,
                    category="detection",
                    evidence="Detection confidence too low; generic checks only.",
                )
            )
    finally:
        if owns_client:
            client.close()

    result.finished_at = utcnow_iso()
    result.duration_seconds = time.perf_counter() - t0
    return result

"""Shared fixtures for CMScanner tests."""

from __future__ import annotations

import pytest

from cmscanner.models import ScanConfig
from cmscanner.signatures.loader import SignatureStore


@pytest.fixture
def config() -> ScanConfig:
    return ScanConfig(plugins_mode="none", check_headers=True, check_exposure=True, timeout=5.0)


@pytest.fixture
def empty_signatures() -> SignatureStore:
    return SignatureStore({})

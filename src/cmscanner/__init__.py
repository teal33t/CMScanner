"""CMScanner — modern CMS security scanner for authorized testing."""

from cmscanner.models import Finding, ScanConfig, Severity, Target
from cmscanner.pipeline import run_scan

__version__ = "2.1.0"
__all__ = ["Finding", "ScanConfig", "Severity", "Target", "__version__", "run_scan"]

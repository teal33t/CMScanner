"""Core domain models. No I/O, no global mutable state."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse, urlunparse


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        return order.index(self)


class CMS(StrEnum):
    WORDPRESS = "wordpress"
    JOOMLA = "joomla"
    DRUPAL = "drupal"
    MOODLE = "moodle"
    GHOST = "ghost"
    PRESTASHOP = "prestashop"
    STRAPI = "strapi"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Target:
    """A validated scan target."""

    url: str
    scheme: str
    host: str
    port: int | None
    base_path: str

    @classmethod
    def parse(cls, raw: str) -> Target:
        text = raw.strip()
        if not text:
            raise ValueError("target URL is empty")
        if "://" not in text:
            text = "https://" + text
        parsed = urlparse(text)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError(f"unsupported scheme: {parsed.scheme!r}")
        if not parsed.hostname:
            raise ValueError(f"invalid target URL: {raw!r}")
        # Strip control characters that break http.client (common scanner footgun).
        cleaned = "".join(ch for ch in text if ord(ch) >= 32)
        parsed = urlparse(cleaned)
        host = parsed.hostname
        if not host:
            raise ValueError(f"invalid target URL: {raw!r}")
        path = parsed.path.rstrip("/")
        return cls(
            url=urlunparse((parsed.scheme, parsed.netloc, path, "", "", "")).rstrip("/"),
            scheme=parsed.scheme,
            host=host,
            port=parsed.port,
            base_path=path,
        )

    @property
    def origin(self) -> str:
        netloc = self.host if self.port is None else f"{self.host}:{self.port}"
        return f"{self.scheme}://{netloc}"

    def join(self, path: str) -> str:
        if not path.startswith("/"):
            path = "/" + path
        return f"{self.url}{path}" if self.base_path else f"{self.origin}{path}"


@dataclass(frozen=True, slots=True)
class ScanConfig:
    """Immutable scan configuration."""

    threads: int = 8
    timeout: float = 10.0
    verify_tls: bool = True
    user_agent: str = "CMScanner/2.0 (+https://github.com/teal33t/CMScanner)"
    force_cms: CMS | None = None
    plugins_mode: str = "small"  # small | full | none
    check_headers: bool = True
    check_exposure: bool = True
    max_redirects: int = 5
    rate_limit_per_host: float = 0.0  # seconds between requests; 0 = no delay
    follow_redirects: bool = True

    def __post_init__(self) -> None:
        if self.threads < 1:
            raise ValueError("threads must be >= 1")
        if self.timeout <= 0:
            raise ValueError("timeout must be > 0")
        if self.plugins_mode not in {"small", "full", "none"}:
            raise ValueError("plugins_mode must be small|full|none")


@dataclass(slots=True)
class Finding:
    """A single security or inventory observation."""

    title: str
    severity: Severity
    cms: CMS = CMS.UNKNOWN
    component: str | None = None
    version: str | None = None
    url: str | None = None
    evidence: str | None = None
    confidence: str = "medium"  # high | medium | low
    cve: str | None = None
    references: tuple[str, ...] = ()
    category: str = "general"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["cms"] = self.cms.value
        data["references"] = list(self.references)
        return data


@dataclass(slots=True)
class ScanResult:
    target: Target
    cms: CMS = CMS.UNKNOWN
    cms_version: str | None = None
    findings: list[Finding] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    scanner_version: str = "2.0.0"

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity.rank, f.title))

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.rank).severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": "cmscanner",
            "scanner_version": self.scanner_version,
            "target": self.target.url,
            "cms": self.cms.value,
            "cms_version": self.cms_version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "summary": {
                "total": len(self.findings),
                "by_severity": _count_by_severity(self.findings),
                "max_severity": _max_severity_value(self.findings),
            },
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }


def _max_severity_value(findings: list[Finding]) -> str | None:
    if not findings:
        return None
    return max(findings, key=lambda f: f.severity.rank).severity.value


def _count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


def utcnow_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()

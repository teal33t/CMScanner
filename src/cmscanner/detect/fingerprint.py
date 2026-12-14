"""Scored CMS fingerprinting — multi-signal, not single-path guessing."""

from __future__ import annotations

from dataclasses import dataclass, field

from cmscanner.models import CMS, Finding, ScanConfig, Severity, Target
from cmscanner.net import HttpClient


@dataclass(slots=True)
class Signal:
    cms: CMS
    weight: int
    label: str
    evidence: str
    version: str | None = None


@dataclass(slots=True)
class DetectionResult:
    cms: CMS = CMS.UNKNOWN
    version: str | None = None
    confidence: str = "low"
    score: int = 0
    signals: list[Signal] = field(default_factory=list)

    def to_findings(self) -> list[Finding]:
        if self.cms is CMS.UNKNOWN:
            return [
                Finding(
                    title="CMS not identified",
                    severity=Severity.INFO,
                    confidence="low",
                    category="detection",
                    evidence="No fingerprint signals matched. Use --cms to force a scanner.",
                )
            ]
        evidence = "; ".join(s.label for s in self.signals[:6]) or self.cms.value
        return [
            Finding(
                title=f"CMS identified: {self.cms.value}"
                + (f" {self.version}" if self.version else ""),
                severity=Severity.INFO,
                cms=self.cms,
                version=self.version,
                confidence=self.confidence,
                category="detection",
                evidence=evidence,
            )
        ]


def detect_cms(client: HttpClient, target: Target, config: ScanConfig) -> DetectionResult:
    if config.force_cms is not None:
        return DetectionResult(
            cms=config.force_cms,
            confidence="high",
            score=100,
            signals=[Signal(config.force_cms, 100, "forced by --cms", "--cms flag")],
        )

    signals: list[Signal] = []
    signals.extend(_probe_home(client, target))
    signals.extend(_probe_wp(client, target))
    signals.extend(_probe_joomla(client, target))
    signals.extend(_probe_drupal(client, target))
    signals.extend(_probe_moodle(client, target))
    signals.extend(_probe_ghost(client, target))
    signals.extend(_probe_prestashop(client, target))
    signals.extend(_probe_strapi(client, target))

    scores: dict[CMS, int] = {
        cms: 0
        for cms in (
            CMS.WORDPRESS,
            CMS.JOOMLA,
            CMS.DRUPAL,
            CMS.MOODLE,
            CMS.GHOST,
            CMS.PRESTASHOP,
            CMS.STRAPI,
        )
    }
    versions: dict[CMS, str | None] = {cms: None for cms in scores}
    for sig in signals:
        scores[sig.cms] += sig.weight
        if sig.version and not versions[sig.cms]:
            versions[sig.cms] = sig.version

    best = max(scores, key=lambda c: scores[c])
    best_score = scores[best]
    if best_score < 8:
        return DetectionResult(signals=signals)

    if best_score >= 25:
        confidence = "high"
    elif best_score >= 15:
        confidence = "medium"
    else:
        confidence = "low"

    return DetectionResult(
        cms=best,
        version=versions[best],
        confidence=confidence,
        score=best_score,
        signals=sorted(signals, key=lambda s: -s.weight),
    )


def _probe_home(client: HttpClient, target: Target) -> list[Signal]:
    out: list[Signal] = []
    try:
        resp = client.get(target.url)
    except Exception:
        return out
    body = resp.text.lower()
    headers = resp.headers

    if 'content="wordpress' in body or "/wp-content/" in body or "/wp-includes/" in body:
        out.append(Signal(CMS.WORDPRESS, 12, "wp-content/wp-includes in homepage", target.url))
    if 'content="joomla' in body or "/media/system/js/" in body or "joomla!" in body:
        out.append(Signal(CMS.JOOMLA, 12, "Joomla markers in homepage", target.url))
    if "drupal-settings-json" in body or "/sites/default/files/" in body or "drupal.js" in body:
        out.append(Signal(CMS.DRUPAL, 12, "Drupal markers in homepage", target.url))
    if "moodle" in body and ("/theme/" in body or "/lib/javascript/" in body):
        out.append(Signal(CMS.MOODLE, 10, "Moodle markers in homepage", target.url))
    if "/content/themes/" in body or "ghost-sdk" in body or 'content="Ghost' in resp.text:
        out.append(Signal(CMS.GHOST, 12, "Ghost markers in homepage", target.url))
    if "prestashop" in body or ("/modules/" in body and "ps_" in body):
        out.append(Signal(CMS.PRESTASHOP, 10, "PrestaShop markers in homepage", target.url))
    if "/uploads/" in body and "strapi" in body.lower():
        out.append(Signal(CMS.STRAPI, 12, "Strapi markers in homepage", target.url))

    powered = (headers.get("x-powered-by") or "").lower()
    if "wp engine" in powered or "wordpress" in powered:
        out.append(Signal(CMS.WORDPRESS, 6, "x-powered-by wordpress", powered))
    if "moodle" in powered:
        out.append(Signal(CMS.MOODLE, 8, "x-powered-by moodle", powered))
    if "ghost" in powered:
        out.append(Signal(CMS.GHOST, 10, "x-powered-by ghost", powered))
    if "strapi" in powered or "x-strapi" in headers:
        out.append(Signal(CMS.STRAPI, 10, "x-powered-by strapi", powered or "x-strapi"))

    generator = _meta_generator(resp.text)
    if generator:
        low = generator.lower()
        if "wordpress" in low:
            out.append(
                Signal(CMS.WORDPRESS, 15, "generator meta", generator, _extract_version(generator))
            )
        elif "joomla" in low:
            out.append(
                Signal(CMS.JOOMLA, 15, "generator meta", generator, _extract_version(generator))
            )
        elif "drupal" in low:
            out.append(
                Signal(CMS.DRUPAL, 15, "generator meta", generator, _extract_version(generator))
            )
        elif "moodle" in low:
            out.append(
                Signal(CMS.MOODLE, 15, "generator meta", generator, _extract_version(generator))
            )
        elif "ghost" in low:
            out.append(
                Signal(CMS.GHOST, 15, "generator meta", generator, _extract_version(generator))
            )
        elif "prestashop" in low:
            out.append(
                Signal(CMS.PRESTASHOP, 15, "generator meta", generator, _extract_version(generator))
            )
        elif "strapi" in low:
            out.append(
                Signal(CMS.STRAPI, 15, "generator meta", generator, _extract_version(generator))
            )
    return out


def _probe_wp(client: HttpClient, target: Target) -> list[Signal]:
    out: list[Signal] = []
    checks = [
        ("/wp-json/", 14, "WP REST API"),
        ("/wp-login.php", 12, "wp-login.php"),
        ("/xmlrpc.php", 8, "xmlrpc.php"),
        ("/wp-includes/js/wp-embed.min.js", 12, "wp-embed.js"),
    ]
    for path, weight, label in checks:
        try:
            resp = client.get(target.join(path))
        except Exception:
            continue
        if resp.status_code == 200:
            if (path == "/wp-json/" and "namespaces" in resp.text) or path != "/wp-json/":
                out.append(Signal(CMS.WORDPRESS, weight, label, resp.final_url))
        elif resp.status_code == 403 and path in {"/wp-login.php", "/xmlrpc.php"}:
            out.append(Signal(CMS.WORDPRESS, weight - 4, f"{label} (403)", resp.final_url))
    return out


def _probe_joomla(client: HttpClient, target: Target) -> list[Signal]:
    out: list[Signal] = []
    for path, weight, label in [
        ("/administrator/", 12, "Joomla admin"),
        ("/media/system/js/core.js", 12, "Joomla core.js"),
        ("/language/en-GB/en-GB.xml", 10, "Joomla language tag"),
    ]:
        try:
            resp = client.get(target.join(path))
        except Exception:
            continue
        if resp.status_code == 200:
            out.append(Signal(CMS.JOOMLA, weight, label, resp.final_url))
    return out


def _probe_drupal(client: HttpClient, target: Target) -> list[Signal]:
    out: list[Signal] = []
    for path, weight, label in [
        ("/core/misc/drupal.js", 12, "Drupal core js"),
        ("/sites/default/settings.php", 10, "Drupal settings.php"),
        ("/user/login", 8, "Drupal user login"),
        ("/CHANGELOG.txt", 6, "Drupal CHANGELOG"),
    ]:
        try:
            resp = client.get(target.join(path))
        except Exception:
            continue
        if resp.status_code == 200 and label != "Drupal settings.php":
            out.append(
                Signal(CMS.DRUPAL, weight, label, resp.final_url, _extract_version(resp.text[:500]))
            )
        elif resp.status_code in {403, 401} and "settings" in path:
            out.append(Signal(CMS.DRUPAL, weight, f"{label} (protected)", resp.final_url))
    return out


def _probe_moodle(client: HttpClient, target: Target) -> list[Signal]:
    out: list[Signal] = []
    for path, weight, label in [
        ("/login/index.php", 10, "Moodle login"),
        ("/lib/javascript.php", 8, "Moodle javascript.php"),
        ("/theme/image.php", 6, "Moodle theme image.php"),
    ]:
        try:
            resp = client.get(target.join(path))
        except Exception:
            continue
        if resp.status_code == 200:
            body = resp.text.lower()
            if "moodle" in body or path != "/login/index.php":
                out.append(Signal(CMS.MOODLE, weight, label, resp.final_url))
    return out


def _probe_ghost(client: HttpClient, target: Target) -> list[Signal]:
    out: list[Signal] = []
    for path, weight, label in [
        ("/ghost/", 12, "Ghost admin"),
        ("/ghost/api/admin/site/", 12, "Ghost admin API"),
        ("/content/themes/casper/", 10, "Ghost casper theme"),
        ("/members/", 8, "Ghost members"),
    ]:
        try:
            resp = client.get(target.join(path))
        except Exception:
            continue
        if resp.status_code == 200:
            out.append(Signal(CMS.GHOST, weight, label, resp.final_url))
    return out


def _probe_prestashop(client: HttpClient, target: Target) -> list[Signal]:
    out: list[Signal] = []
    for path, weight, label in [
        ("/install/version", 14, "PrestaShop version file"),
        ("/modules/", 8, "PrestaShop modules dir"),
        ("/admin-dev/", 8, "PrestaShop admin-dev"),
        ("/themes/classic/", 10, "PrestaShop classic theme"),
    ]:
        try:
            resp = client.get(target.join(path))
        except Exception:
            continue
        if resp.status_code == 200:
            version = None
            if path == "/install/version":
                version = _extract_version(resp.text[:80])
            elif "version" in resp.text[:200]:
                version = _extract_version(resp.text[:200])
            out.append(Signal(CMS.PRESTASHOP, weight, label, resp.final_url, version))
    return out


def _probe_strapi(client: HttpClient, target: Target) -> list[Signal]:
    out: list[Signal] = []
    for path, weight, label in [
        ("/admin/init", 12, "Strapi admin init"),
        ("/_health", 10, "Strapi health"),
        ("/content-type-builder/content-types", 12, "Strapi CTB"),
        ("/api", 8, "Strapi API root"),
    ]:
        try:
            resp = client.get(target.join(path))
        except Exception:
            continue
        if resp.status_code == 200:
            body = resp.text[:500].lower()
            if path == "/api" and "strapi" not in body and "data" not in body:
                continue
            out.append(Signal(CMS.STRAPI, weight, label, resp.final_url))
    return out


def _meta_generator(html: str) -> str | None:
    lower = html.lower()
    key = 'name="generator"'
    idx = lower.find(key)
    if idx < 0:
        key = "name='generator'"
        idx = lower.find(key)
    if idx < 0:
        return None
    window = html[idx : idx + 200]
    start = window.find("content=")
    if start < 0:
        return None
    rest = window[start + 8 :].lstrip("\"' ")
    end = 0
    quote = rest[0] if rest else '"'
    if quote in {'"', "'"}:
        end = rest.find(quote, 1)
        return rest[1:end] if end > 0 else rest[:80]
    return rest.split(">")[0][:80]


def _extract_version(text: str) -> str | None:
    import re

    match = re.search(r"\b(\d+\.\d+(?:\.\d+)*)\b", text)
    return match.group(1) if match else None

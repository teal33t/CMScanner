import httpx
import respx

from cmscanner.models import CMS, ScanConfig, Severity, Target
from cmscanner.net import HttpClient
from cmscanner.pipeline import run_scan
from cmscanner.scanners.wordpress import WordPressScanner
from cmscanner.signatures.loader import SignatureStore


@respx.mock
def test_wordpress_user_enum_finding():
    respx.get("https://wp.example/").mock(
        return_value=httpx.Response(200, text='<link href="/wp-content/themes/x/"/>')
    )
    respx.get(url__regex=r"https://wp\.example/.*").mock(
        return_value=httpx.Response(200, text='{"slug":"admin"} users namespaces')
    )
    # Narrow: users endpoint
    respx.get("https://wp.example/wp-json/wp/v2/users?per_page=5").mock(
        return_value=httpx.Response(200, text='[{"slug":"admin","id":1}]')
    )

    config = ScanConfig(plugins_mode="none")
    scanner = WordPressScanner()
    with HttpClient(config) as client:
        findings = scanner.scan(
            client, Target.parse("https://wp.example"), config, SignatureStore({})
        )

    titles = [f.title for f in findings]
    assert any("user enumeration" in t.lower() for t in titles)


@respx.mock
def test_pipeline_end_to_end_wordpress():
    respx.get("https://site.example/").mock(
        return_value=httpx.Response(
            200,
            text='<html><meta name="generator" content="WordPress 6.6.2"><link href="/wp-content/plugins/elementor/"/></html>',
        )
    )
    respx.get(url__regex=r"https://site\.example/.*").mock(return_value=httpx.Response(404))

    result = run_scan("https://site.example", ScanConfig(plugins_mode="none"))
    assert result.cms is CMS.WORDPRESS
    assert result.cms_version == "6.6.2"
    assert any(f.category == "detection" for f in result.findings)
    assert result.duration_seconds >= 0


@respx.mock
def test_exposure_check_git():
    respx.get("https://leak.example/").mock(return_value=httpx.Response(200, text="ok"))
    respx.get("https://leak.example/.git/HEAD").mock(
        return_value=httpx.Response(200, text="ref: refs/heads/main\n")
    )
    respx.get(url__regex=r"https://leak\.example/.*").mock(return_value=httpx.Response(404))

    result = run_scan(
        "https://leak.example",
        ScanConfig(plugins_mode="none", check_headers=False, check_exposure=True),
    )
    hits = [f for f in result.findings if f.category == "exposure"]
    assert any("Git repository" in f.title for f in hits)
    assert any(f.severity is Severity.HIGH for f in hits)

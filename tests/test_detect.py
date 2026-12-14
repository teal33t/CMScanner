import httpx
import respx

from cmscanner.detect import detect_cms
from cmscanner.models import CMS, ScanConfig, Target
from cmscanner.net import HttpClient


@respx.mock
def test_detect_wordpress_from_generator():
    respx.get("https://blog.example").mock(
        return_value=httpx.Response(
            200,
            text='<html><meta name="generator" content="WordPress 6.7.1" /></html>',
        )
    )
    # other probes can 404
    respx.get(url__regex=r"https://blog\.example/.*").mock(return_value=httpx.Response(404))

    config = ScanConfig(plugins_mode="none")
    with HttpClient(config) as client:
        result = detect_cms(client, Target.parse("https://blog.example"), config)
    assert result.cms is CMS.WORDPRESS
    assert result.version == "6.7.1"
    assert result.confidence in {"high", "medium"}


@respx.mock
def test_detect_unknown_without_signals():
    respx.get(url__regex=r".*").mock(return_value=httpx.Response(404, text="nope"))
    config = ScanConfig(plugins_mode="none")
    with HttpClient(config) as client:
        result = detect_cms(client, Target.parse("https://unknown.example"), config)
    assert result.cms is CMS.UNKNOWN


@respx.mock
def test_force_cms_skips_probes():
    config = ScanConfig(plugins_mode="none", force_cms=CMS.DRUPAL)
    with HttpClient(config) as client:
        result = detect_cms(client, Target.parse("https://x.example"), config)
    assert result.cms is CMS.DRUPAL
    assert result.confidence == "high"

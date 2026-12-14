import httpx
import respx

from cmscanner.detect import detect_cms
from cmscanner.models import CMS, ScanConfig, Target
from cmscanner.net import HttpClient


@respx.mock
def test_detect_ghost_from_generator():
    respx.get("https://pub.example/").mock(
        return_value=httpx.Response(
            200, text='<html><meta name="generator" content="Ghost 5.82.2" /></html>'
        )
    )
    respx.get(url__regex=r"https://pub\.example/.*").mock(return_value=httpx.Response(404))

    config = ScanConfig(plugins_mode="none")
    with HttpClient(config) as client:
        result = detect_cms(client, Target.parse("https://pub.example"), config)
    assert result.cms is CMS.GHOST
    assert result.version == "5.82.2"


@respx.mock
def test_detect_prestashop_from_version_file():
    respx.get("https://store.example/").mock(return_value=httpx.Response(200, text="ok"))
    respx.get("https://store.example/install/version").mock(
        return_value=httpx.Response(200, text="8.1.6")
    )
    respx.get(url__regex=r"https://store\.example/.*").mock(return_value=httpx.Response(404))

    config = ScanConfig(plugins_mode="none")
    with HttpClient(config) as client:
        result = detect_cms(client, Target.parse("https://store.example"), config)
    assert result.cms is CMS.PRESTASHOP
    assert result.version == "8.1.6"


@respx.mock
def test_detect_strapi_from_admin_init():
    respx.get("https://headless.example/").mock(
        return_value=httpx.Response(200, text="<html><div>strapi</div></html>")
    )
    respx.get("https://headless.example/admin/init").mock(
        return_value=httpx.Response(200, text='{"data":{"uuid":"x","currentEnvironment":"prod"}}')
    )
    respx.get(url__regex=r"https://headless\.example/.*").mock(return_value=httpx.Response(404))

    config = ScanConfig(plugins_mode="none")
    with HttpClient(config) as client:
        result = detect_cms(client, Target.parse("https://headless.example"), config)
    assert result.cms is CMS.STRAPI

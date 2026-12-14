import httpx
import respx

from cmscanner.models import CMS, ScanConfig, Target
from cmscanner.net import HttpClient
from cmscanner.scanners.ghost import GhostScanner
from cmscanner.scanners.prestashop import PrestaShopScanner
from cmscanner.scanners.strapi import StrapiScanner
from cmscanner.signatures.loader import SignatureStore


@respx.mock
def test_ghost_detection_and_exposure():
    respx.get("https://blog.ghost.example/").mock(
        return_value=httpx.Response(
            200,
            text='<html><meta name="generator" content="Ghost 5.87.0"><script src="/content/themes/casper/"></script></html>',
        )
    )
    respx.get("https://blog.ghost.example/ghost/").mock(
        return_value=httpx.Response(200, text="Ghost admin sign in")
    )
    respx.get("https://blog.ghost.example/ghost/api/admin/site/").mock(
        return_value=httpx.Response(200, text='{"version":"5.87.0"}')
    )
    respx.get("https://blog.ghost.example/.ghost.json").mock(
        return_value=httpx.Response(200, text='{"url":"https://blog.ghost.example","database":{}}')
    )
    respx.get(url__regex=r"https://blog\.ghost\.example/.*").mock(return_value=httpx.Response(404))

    config = ScanConfig(plugins_mode="none")
    scanner = GhostScanner()
    with HttpClient(config) as client:
        findings = scanner.scan(
            client, Target.parse("https://blog.ghost.example"), config, SignatureStore({})
        )

    titles = " | ".join(f.title for f in findings)
    assert "Ghost version 5.87.0" in titles
    assert "admin panel" in titles.lower() or "Ghost admin" in titles
    assert "config file exposed" in titles


@respx.mock
def test_prestashop_module_inventory():
    respx.get("https://shop.example/modules/ps_facetedsearch/").mock(
        return_value=httpx.Response(200, text="module")
    )
    respx.get(url__regex=r"https://shop\.example/.*").mock(return_value=httpx.Response(404))

    config = ScanConfig(plugins_mode="small")
    scanner = PrestaShopScanner()
    store = SignatureStore({(CMS.PRESTASHOP, "modules"): ["ps_facetedsearch", "missingmod"]})
    with HttpClient(config) as client:
        findings = scanner.scan(client, Target.parse("https://shop.example"), config, store)

    assert any("ps_facetedsearch" in f.title for f in findings)
    assert any(f.cms is CMS.PRESTASHOP for f in findings)


@respx.mock
def test_strapi_admin_api_exposure():
    respx.get("https://api.example/").mock(
        return_value=httpx.Response(200, text="<html>strapi</html>")
    )
    respx.get("https://api.example/documentation").mock(
        return_value=httpx.Response(200, text="swagger docs")
    )
    respx.get("https://api.example/content-type-builder/content-types").mock(
        return_value=httpx.Response(200, text='{"data":[]}')
    )
    respx.get("https://api.example/admin").mock(
        return_value=httpx.Response(200, text='<html><div id="strapi">admin</div></html>')
    )
    respx.get(url__regex=r"https://api\.example/.*").mock(return_value=httpx.Response(404))

    config = ScanConfig(plugins_mode="none")
    scanner = StrapiScanner()
    with HttpClient(config) as client:
        findings = scanner.scan(
            client, Target.parse("https://api.example"), config, SignatureStore({})
        )

    titles = [f.title for f in findings]
    assert any("Swagger" in t for t in titles)
    assert any("Content-type builder" in t for t in titles)
    assert any(f.cms is CMS.STRAPI for f in findings)

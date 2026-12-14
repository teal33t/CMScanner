from cmscanner.models import CMS, Finding, ScanConfig, Severity, Target


def test_target_parse_adds_https():
    t = Target.parse("example.com")
    assert t.scheme == "https"
    assert t.host == "example.com"
    assert t.url == "https://example.com"


def test_target_parse_strips_trailing_slash():
    t = Target.parse("https://example.com/shop/")
    assert t.url == "https://example.com/shop"
    assert t.join("/wp-login.php") == "https://example.com/shop/wp-login.php"


def test_target_rejects_bad_scheme():
    try:
        Target.parse("ftp://example.com")
    except ValueError as exc:
        assert "scheme" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_target_strips_control_chars():
    t = Target.parse("https://example.com/\x00admin")
    assert "\x00" not in t.url


def test_scan_config_validation():
    try:
        ScanConfig(threads=0)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for threads")


def test_finding_to_dict():
    f = Finding(title="t", severity=Severity.HIGH, cms=CMS.WORDPRESS, component="woocommerce")
    data = f.to_dict()
    assert data["severity"] == "high"
    assert data["cms"] == "wordpress"
    assert data["component"] == "woocommerce"


def test_severity_rank_order():
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.INFO.rank

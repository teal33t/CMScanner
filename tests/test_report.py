import json

from cmscanner.cli import main
from cmscanner.models import CMS, Finding, ScanResult, Severity, Target
from cmscanner.report import render_json, render_markdown, render_sarif


def _result() -> ScanResult:
    target = Target.parse("https://shop.example")
    result = ScanResult(target=target, cms=CMS.WORDPRESS, cms_version="6.7.1")
    result.add(
        Finding(
            title="WordPress user enumeration via REST API",
            severity=Severity.MEDIUM,
            cms=CMS.WORDPRESS,
            url="https://shop.example/wp-json/wp/v2/users",
            confidence="high",
            category="exposure",
        )
    )
    result.add(
        Finding(
            title="Missing Content-Security-Policy",
            severity=Severity.MEDIUM,
            category="headers",
        )
    )
    return result


def test_render_json_roundtrip():
    data = json.loads(render_json(_result()))
    assert data["scanner"] == "cmscanner"
    assert data["summary"]["total"] == 2
    assert data["cms"] == "wordpress"


def test_render_markdown_contains_table():
    md = render_markdown(_result())
    assert "# CMScanner report" in md
    assert "WordPress user enumeration" in md
    assert "| Severity |" in md


def test_render_sarif_valid_shape():
    sarif = json.loads(render_sarif(_result()))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "CMScanner"
    assert len(run["results"]) == 2


def test_cli_version(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    captured = capsys.readouterr()
    assert "cmscanner" in captured.out


def test_cli_doctor():
    assert main(["doctor"]) == 0

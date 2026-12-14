"""CMScanner command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cmscanner import __version__
from cmscanner.models import CMS, ScanConfig, Severity, Target
from cmscanner.pipeline import run_scan
from cmscanner.report import write_report

BANNER = (
    "CMScanner — authorized security testing only.\n"
    "You must have permission to scan the target. Unauthorized scanning is illegal."
)

_CMS_MAP = {
    "auto": None,
    "wp": CMS.WORDPRESS,
    "wordpress": CMS.WORDPRESS,
    "joomla": CMS.JOOMLA,
    "j": CMS.JOOMLA,
    "drupal": CMS.DRUPAL,
    "d": CMS.DRUPAL,
    "moodle": CMS.MOODLE,
    "m": CMS.MOODLE,
    "ghost": CMS.GHOST,
    "g": CMS.GHOST,
    "prestashop": CMS.PRESTASHOP,
    "ps": CMS.PRESTASHOP,
    "strapi": CMS.STRAPI,
    "s": CMS.STRAPI,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cmscanner",
        description="CMScanner — modern CMS security scanner (WordPress, Joomla, Drupal, Moodle, Ghost, PrestaShop, Strapi)",
        epilog=(
            "Examples:\n"
            "  cmscanner scan https://example.com\n"
            "  cmscanner scan example.com --cms wp --format json -o report.json\n"
            "  cmscanner scan -i targets.txt --format sarif -o out.sarif\n"
            "  cmscanner doctor\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"cmscanner {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan one or more targets")
    scan.add_argument("target", nargs="?", help="target URL")
    scan.add_argument("-i", "--input", dest="input_file", help="file with one target per line")
    scan.add_argument("--cms", choices=sorted(_CMS_MAP), default="auto", help="force CMS type")
    scan.add_argument(
        "--plugins",
        choices=["small", "full", "none"],
        default="small",
        help="plugin enumeration depth (default: small)",
    )
    scan.add_argument("-o", "--output", help="write report to file")
    scan.add_argument(
        "--format",
        choices=["console", "json", "markdown", "sarif"],
        default="console",
        help="report format (default: console)",
    )
    scan.add_argument("-t", "--threads", type=int, default=8, help="worker threads (default: 8)")
    scan.add_argument("--timeout", type=float, default=10.0, help="request timeout seconds")
    scan.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    scan.add_argument("-A", "--user-agent", help="custom User-Agent")
    scan.add_argument("--no-headers", action="store_true", help="skip HTTP header checks")
    scan.add_argument("--no-exposure", action="store_true", help="skip generic exposure checks")
    scan.add_argument(
        "--rate-limit", type=float, default=0.0, help="seconds between requests per host"
    )
    scan.add_argument("-v", "--verbose", action="store_true", help="verbose console output")
    scan.add_argument("--banner", action="store_true", help="print authorization banner")

    doctor = sub.add_parser("doctor", help="check local installation health")
    doctor.add_argument("--banner", action="store_true")

    return parser


def _load_targets(args: argparse.Namespace) -> list[str]:
    targets: list[str] = []
    if args.target:
        targets.append(args.target)
    if args.input_file:
        path = Path(args.input_file)
        if not path.is_file():
            raise SystemExit(f"input file not found: {path}")
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    if not targets:
        raise SystemExit("no target provided. Use TARGET or -i FILE.")
    return targets


def _config_from_args(args: argparse.Namespace) -> ScanConfig:
    forced = _CMS_MAP[args.cms]
    return ScanConfig(
        threads=args.threads,
        timeout=args.timeout,
        verify_tls=not args.insecure,
        user_agent=args.user_agent or "CMScanner/2.0 (+https://github.com/teal33t/CMScanner)",
        force_cms=forced,
        plugins_mode=args.plugins,
        check_headers=not args.no_headers,
        check_exposure=not args.no_exposure,
        rate_limit_per_host=args.rate_limit,
    )


def _exit_code(max_severity: Severity | None) -> int:
    if max_severity is None:
        return 0
    return 1 if max_severity.rank >= Severity.HIGH.rank else 0


def cmd_scan(args: argparse.Namespace) -> int:
    if args.banner:
        print(BANNER, file=sys.stderr)
    config = _config_from_args(args)
    targets = _load_targets(args)
    reports: list[str] = []
    worst = 0
    for raw in targets:
        try:
            target = Target.parse(raw)
        except ValueError as exc:
            print(f"error: {raw}: {exc}", file=sys.stderr)
            worst = max(worst, 2)
            continue
        try:
            result = run_scan(target, config)
        except Exception as exc:
            print(f"error: scan failed for {target.url}: {exc}", file=sys.stderr)
            worst = max(worst, 3)
            continue

        out_path = args.output
        if len(targets) > 1 and out_path:
            suffix = Path(out_path).suffix or ".txt"
            out_path = str(Path(out_path).with_suffix("")) + f"_{target.host}{suffix}"
        payload = write_report(result, args.format, out_path, verbose=args.verbose)
        if payload and not out_path:
            print(payload)
        if (out_path and args.format != "console") or (out_path and args.format == "console"):
            reports.append(out_path)
            print(f"report written: {out_path}", file=sys.stderr)

        code = _exit_code(result.max_severity())
        worst = max(worst, code)

    return worst


def cmd_doctor(_args: argparse.Namespace) -> int:
    print(f"cmscanner {__version__}")
    print(f"python    {sys.version.split()[0]}")
    try:
        import httpx

        print(f"httpx     {httpx.__version__}")
    except Exception:  # pragma: no cover
        print("httpx     MISSING")
        return 1
    try:
        import cmscanner.signatures as sigs

        store = sigs.default_store()
        total = len(list(store.all_names()))
        print(f"signatures {total} curated component names loaded")
        if total == 0:
            print("warning: signature datasets empty")
            return 1
    except Exception as exc:  # pragma: no cover
        print(f"signatures FAILED ({exc})")
        return 1
    print("status    ok")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "doctor":
        return cmd_doctor(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

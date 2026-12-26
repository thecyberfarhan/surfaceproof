"""Command-line interface for surfaceproof."""
import argparse
import json
import sys

from . import __version__, report
from .apk import ApkError, open_apk
from .audit import Audit
from .device import RealAdb, RecordedDevice, devices

EXIT_OK, EXIT_FINDINGS, EXIT_UNTESTED = 0, 1, 2


def build_parser():
    p = argparse.ArgumentParser(
        prog="surfaceproof",
        description="Confirm, not just list, an Android APK's exploitable surface: parse exported "
                    "components, deep links and WebView bridges, then fire real intents at a device "
                    "and report only what is proven, with evidence.")
    p.add_argument("apk", nargs="?", help="path to the APK to analyse")

    tgt = p.add_argument_group("device (how to confirm)")
    tgt.add_argument("--serial", metavar="ID", help="adb serial of the device/emulator to probe")
    tgt.add_argument("--static", action="store_true",
                     help="do not touch a device: static analysis only (nothing can be CONFIRMED)")
    tgt.add_argument("--replay", metavar="FILE", help="replay a recorded session instead of a device")
    tgt.add_argument("--adb", default="adb", help="path to the adb binary (default: adb)")
    tgt.add_argument("--timeout", type=float, default=20.0, help="per-probe timeout in seconds")
    tgt.add_argument("--list-devices", action="store_true", help="list attached devices and exit")

    checks = p.add_argument_group("what to test")
    checks.add_argument("--include-writes", action="store_true",
                        help="also fire broadcasts and provider inserts (they can change device "
                             "state): use only on a disposable test device")

    out = p.add_argument_group("output")
    out.add_argument("--json", metavar="FILE", help="write findings + coverage as JSON")
    out.add_argument("--md", metavar="FILE", help="write a Markdown report (pentest appendix)")
    out.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0 (CI code scanning)")
    out.add_argument("--fail-on", choices=["confirmed", "suspected", "none"], default="confirmed",
                     help="exit 1 at this level or worse (default: confirmed). Exit 2 = nothing tested")
    out.add_argument("--no-color", action="store_true", help="disable coloured output")
    out.add_argument("--version", action="version", version=f"surfaceproof {__version__}")
    return p


def _pick_transport(args, p):
    if args.static:
        return None
    if args.replay:
        try:
            with open(args.replay, encoding="utf-8") as f:
                return RecordedDevice(json.load(f))
        except (OSError, ValueError) as e:
            p.error(f"could not read --replay file: {e}")
    serial = args.serial
    if not serial:
        attached = devices(args.adb)
        if len(attached) == 1:
            serial = attached[0]
        elif len(attached) > 1:
            p.error(f"several devices attached ({', '.join(attached)}); choose one with --serial")
        else:
            print("  no device attached; running static analysis only (use --serial or --static)\n",
                  file=sys.stderr)
            return None
    return RealAdb(serial=serial, timeout=args.timeout, adb=args.adb)


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)

    if args.list_devices:
        found = devices(args.adb)
        print("\n".join(found) if found else "no devices attached")
        return EXIT_OK
    if not args.apk:
        p.error("give the path to an APK (or --list-devices)")

    transport = _pick_transport(args, p)
    try:
        audit = Audit(open_apk(args.apk), transport=transport, allow_writes=args.include_writes)
    except ApkError as e:
        p.error(str(e))

    findings, coverage = audit.run()

    use_color = sys.stdout.isatty() and not args.no_color
    print(report.report(findings, coverage, use_color))
    _write(args.json, report.to_json(findings, coverage))
    _write(args.md, report.to_markdown(findings, coverage))
    _write(args.sarif, report.to_sarif(findings, coverage))
    for label, path in (("JSON", args.json), ("Markdown", args.md), ("SARIF", args.sarif)):
        if path:
            print(f"  {label} written to {path}")

    n = report.counts(findings)
    if coverage["total_candidates"] == 0:
        return EXIT_UNTESTED
    if args.fail_on == "confirmed" and n["CONFIRMED"]:
        return EXIT_FINDINGS
    if args.fail_on == "suspected" and (n["CONFIRMED"] or n["SUSPECTED"]):
        return EXIT_FINDINGS
    return EXIT_OK


def _write(path, text):
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


if __name__ == "__main__":
    sys.exit(main())

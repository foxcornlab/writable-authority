from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .engine import analyze
from .model import SchemaError
from .report import exit_code, to_json, to_markdown

FAIL_LEVELS = ("none", "low", "medium", "high", "critical")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wa", description="writable-authority: structure-integrity analysis for Windows trust decisions")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="analyze a wa.snapshot/1 JSON file")
    a.add_argument("snapshot")
    a.add_argument("--format", choices=("md", "json"), default="md")
    a.add_argument("--fail-on", choices=FAIL_LEVELS, default="high",
                   help="lowest severity that sets exit code 1 (default: high)")
    a.add_argument("--out", help="write the report here instead of stdout")

    sub.add_parser("version", help="print version")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "version":
        print(f"writable-authority {__version__}")
        return 0
    if args.cmd == "analyze":
        try:
            with open(args.snapshot, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except OSError as exc:
            print(f"error: cannot read {args.snapshot}: {exc}", file=sys.stderr)
            return 2
        except json.JSONDecodeError as exc:
            print(f"error: not valid JSON: {exc}", file=sys.stderr)
            return 2
        try:
            snap, findings = analyze(raw)
        except SchemaError as exc:
            print(f"error: snapshot rejected: {exc}", file=sys.stderr)
            return 2
        if args.format == "md":
            text = to_markdown(snap, findings)
        else:
            text = json.dumps(to_json(snap, findings), indent=2, sort_keys=True) + "\n"
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text)
        else:
            sys.stdout.write(text if text.endswith("\n") else text + "\n")
        return exit_code(findings, args.fail_on)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

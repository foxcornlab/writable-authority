#!/usr/bin/env python3
"""Copy dispatch counts from a known-good snapshot onto another snapshot.

Usage:
    python3 tools/baseline.py clean.json target.json [-o target.baselined.json]

Matches processes by (name, pid) and copies loader_notifications / fls_callbacks /
wnf_subscriptions counts into `baseline_counts`. Processes not present in the
clean snapshot are left untouched and reported on stderr.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys

STRUCTURES = ("loader_notifications", "fls_callbacks", "wnf_subscriptions")


def add_baseline(clean: dict, target: dict) -> tuple[dict, list[str]]:
    out = copy.deepcopy(target)
    table = {(p.get("name"), p.get("pid")): p for p in clean.get("processes", [])}
    missing = []
    for p in out.get("processes", []):
        src = table.get((p.get("name"), p.get("pid")))
        if src is None:
            missing.append(f"{p.get('name')}({p.get('pid')})")
            continue
        p["baseline_counts"] = {k: len(src.get(k, [])) for k in STRUCTURES}
    return out, missing


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("clean")
    ap.add_argument("target")
    ap.add_argument("-o", "--out")
    args = ap.parse_args(argv)
    with open(args.clean, encoding="utf-8") as fh:
        clean = json.load(fh)
    with open(args.target, encoding="utf-8") as fh:
        target = json.load(fh)
    out, missing = add_baseline(clean, target)
    for m in missing:
        print(f"no baseline entry for {m}", file=sys.stderr)
    text = json.dumps(out, indent=2) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

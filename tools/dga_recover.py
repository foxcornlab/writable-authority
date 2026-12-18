#!/usr/bin/env python3
"""Seed recovery for a reference DGA (cross-platform, standard library only).

This is a deliberately synthetic generator used to demonstrate the *method*:
given a few observed domains from a day, brute-force the seed space, confirm
the seed against the other observed days, then predict future days. It cannot
be pointed at a real family because it defines its own generator; adapting the
method to a real family requires that family's algorithm, which is the point.

Generator:
    state0 = (seed + day * 0x9E3779B1) mod 2^32
    for each domain: label = 12 chars from [a-z0-9] taken from bits 16..21 of
    an LCG step (state = state * 1103515245 + 12345 mod 2^32); TLD from
    ("com", "net", "org", "info", "biz").

Usage:
    python3 tools/dga_recover.py demo
    python3 tools/dga_recover.py recover --day 0 --domains a.com,b.net --max-seed 1048576
    python3 tools/dga_recover.py predict --seed 23063 --day 4
"""
from __future__ import annotations

import argparse
import sys

ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
TLDS = ("com", "net", "org", "info", "biz")
A = 1103515245
C = 12345
DAY_MIX = 0x9E3779B1
MASK = 0xFFFFFFFF
LABEL_LEN = 12
DEFAULT_COUNT = 16


def day_state(seed: int, day: int) -> int:
    return ((seed & MASK) + (day * DAY_MIX)) & MASK


def generate_day(seed: int, day: int, count: int = DEFAULT_COUNT, label_len: int = LABEL_LEN) -> list[str]:
    state = day_state(seed, day)
    out = []
    for _ in range(count):
        chars = []
        for _ in range(label_len):
            state = (state * A + C) & MASK
            chars.append(ALPHABET[(state >> 16) % len(ALPHABET)])
        state = (state * A + C) & MASK
        tld = TLDS[(state >> 16) % len(TLDS)]
        out.append("".join(chars) + "." + tld)
    return out


def recover_seed(observed_by_day: dict[int, list[str]], max_seed: int = 1 << 20,
                 count: int = DEFAULT_COUNT, label_len: int = LABEL_LEN) -> int | None:
    """Return the smallest seed in [0, max_seed) consistent with every observed day, or None."""
    if not observed_by_day:
        return None
    first_day = min(observed_by_day)
    anchor = set(observed_by_day[first_day])
    if not anchor:
        return None
    for seed in range(max_seed):
        cand = generate_day(seed, first_day, count=count, label_len=label_len)
        if not anchor.intersection(cand):
            continue
        ok = True
        for day, domains in observed_by_day.items():
            if day == first_day:
                continue
            if not set(domains).issubset(generate_day(seed, day, count=count, label_len=label_len)):
                ok = False
                break
        if ok:
            return seed
    return None


def _cmd_demo(args: argparse.Namespace) -> int:
    hidden = args.seed
    observed_days = [0, 1, 2]
    observed = {d: generate_day(hidden, d)[:8] for d in observed_days}
    print(f"hidden seed        : {hidden} (0x{hidden:X})")
    print(f"observed days      : {observed_days}, 8 of {DEFAULT_COUNT} domains per day")
    for d in observed_days:
        print(f"  day {d}: {', '.join(observed[d][:3])}, ...")
    seed = recover_seed(observed, max_seed=args.max_seed)
    if seed is None:
        print(f"NOT RECOVERED within max_seed={args.max_seed}")
        return 1
    print(f"recovered seed     : {seed} (0x{seed:X})  {'MATCH' if seed == hidden else 'COLLISION (wrong seed)'}")
    recovered = seed == hidden
    if recovered:
        for d in range(3, 3 + args.predict):
            print(f"predicted day {d}: {', '.join(generate_day(seed, d)[:4])}, ...")
    return 0 if recovered else 1


def _cmd_recover(args: argparse.Namespace) -> int:
    domains = [d.strip() for d in args.domains.split(",") if d.strip()]
    seed = recover_seed({args.day: domains}, max_seed=args.max_seed)
    if seed is None:
        print("not found", file=sys.stderr)
        return 1
    print(seed)
    return 0


def _cmd_predict(args: argparse.Namespace) -> int:
    for d in args.days:
        print(f"day {d}:")
        for dom in generate_day(args.seed, d)[: args.show]:
            print(" ", dom)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Reference DGA seed recovery demo (synthetic generator).")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="generate with a hidden seed, recover it, predict future days")
    d.add_argument("--seed", type=int, default=0x5A17)
    d.add_argument("--max-seed", type=int, default=1 << 20)
    d.add_argument("--predict", type=int, default=3)
    d.set_defaults(func=_cmd_demo)

    r = sub.add_parser("recover", help="recover a seed from comma-separated domains")
    r.add_argument("--day", type=int, required=True)
    r.add_argument("--domains", required=True)
    r.add_argument("--max-seed", type=int, default=1 << 20)
    r.set_defaults(func=_cmd_recover)

    q = sub.add_parser("predict", help="predict domains for given days")
    q.add_argument("--seed", type=int, required=True)
    q.add_argument("--days", type=int, nargs="+", required=True)
    q.add_argument("--show", type=int, default=DEFAULT_COUNT)
    q.set_defaults(func=_cmd_predict)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

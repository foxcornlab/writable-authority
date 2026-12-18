from __future__ import annotations

from .checks import dispatch, fork, identity, provenance
from .findings import Finding
from .model import Snapshot, parse_snapshot

CHECKS = (identity.run, provenance.run, dispatch.run, fork.run)


def analyze(raw: dict) -> tuple[Snapshot, list[Finding]]:
    """Validate a snapshot and run every invariant check.

    Raises model.SchemaError if the snapshot does not conform.
    """
    snap = parse_snapshot(raw)
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(snap))
    findings.sort(key=lambda f: f.sort_key())
    return snap, findings

"""I3' — fork consistency (RtlCreateProcessReflection).

Truth source: the image's entry point. Divergence: a new process shares a live
process's mapped image set (a reflection inherits the address space) but its
first thread starts somewhere other than the image entry point.
"""
from __future__ import annotations

from ..findings import Finding
from ..model import Snapshot

TECH = "process-injection-via-rtlcreateprocessreflection"
REMEDIATION = (
    "Compare the new process's mapped image set and initial thread start address against the "
    "image entry point. For non-WER callers, constrain StartRoutine to the image entry point."
)


def run(snap: Snapshot) -> list[Finding]:
    out: list[Finding] = []
    for p in snap.processes:
        r = p.reflection
        if r is None or not r.same_image_set or r.parent_pid is None:
            continue
        if r.thread_start is None or r.image_entry is None:
            out.append(Finding(
                check="I3prime.fork.incomplete_evidence",
                severity="info", invariant="I3'", pid=p.pid, process=p.name,
                structure="reflection_of",
                message="Process appears to be a reflection of another process but thread start or image entry was not captured.",
                evidence={"parent_pid": r.parent_pid},
                techniques=[TECH], remediation="Capture thread start address and image entry point to complete the fork-consistency test.",
            ))
            continue
        if r.thread_start != r.image_entry:
            out.append(Finding(
                check="I3prime.fork.entrypoint_divergence",
                severity="high", invariant="I3'", pid=p.pid, process=p.name,
                structure="reflection_of",
                message=f"Process shares image set with pid {r.parent_pid} but its thread starts at {hex(r.thread_start)}, not the image entry {hex(r.image_entry)}.",
                evidence={"parent_pid": r.parent_pid, "thread_start": hex(r.thread_start),
                          "image_entry": hex(r.image_entry)},
                techniques=[TECH], remediation=REMEDIATION,
            ))
    return out

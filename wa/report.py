from __future__ import annotations

from .findings import SEVERITIES, Finding
from .model import Snapshot

_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    return counts


def exit_code(findings: list[Finding], fail_on: str = "high") -> int:
    if fail_on == "none":
        return 0
    threshold = _ORDER[fail_on]
    return 1 if any(_ORDER[f.severity] >= threshold for f in findings) else 0


def to_json(snap: Snapshot, findings: list[Finding]) -> dict:
    return {
        "schema": "wa.report/1",
        "source_schema": snap.schema,
        "captured_at": snap.captured_at,
        "boot_id": snap.boot_id,
        "build": snap.build,
        "counts": count_by_severity(findings),
        "findings": [f.to_dict() for f in findings],
    }


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|")


def to_markdown(snap: Snapshot, findings: list[Finding]) -> str:
    counts = count_by_severity(findings)
    lines: list[str] = []
    lines.append("# writable-authority report")
    lines.append("")
    lines.append(f"- snapshot: `{snap.schema}` captured `{snap.captured_at or '?'}`")
    lines.append(f"- boot: `{snap.boot_id}`  build: `{snap.build or '?'}`  processes: {len(snap.processes)}")
    lines.append("- counts: " + "  ".join(f"**{s}** {counts[s]}" for s in reversed(SEVERITIES)))
    lines.append("")
    if not findings:
        lines.append("No findings. Every checked invariant is consistent.")
        lines.append("")
        return "\n".join(lines)

    lines.append("| severity | invariant | check | process | detail |")
    lines.append("|---|---|---|---|---|")
    for f in findings:
        proc = f"{_md_escape(f.process or '')} ({f.pid})" if f.pid is not None else "-"
        lines.append(f"| {f.severity} | {f.invariant} | `{f.check}` | {proc} | {_md_escape(f.message)} |")
    lines.append("")
    for f in findings:
        lines.append(f"## [{f.severity}] {f.check}")
        lines.append("")
        proc = f"{f.process} (pid {f.pid})" if f.pid is not None else "snapshot"
        lines.append(f"- process: `{proc}`  structure: `{f.structure or '-'}`  invariant: {f.invariant}")
        if f.techniques:
            lines.append("- matches corpus technique(s): " + ", ".join(f"`{t}`" for t in f.techniques))
        lines.append("")
        lines.append(f.message)
        lines.append("")
        if f.evidence:
            lines.append("```json")
            import json
            lines.append(json.dumps(f.evidence, indent=2, sort_keys=True))
            lines.append("```")
            lines.append("")
        if f.remediation:
            lines.append(f"**Remediation / next step.** {f.remediation}")
            lines.append("")
    return "\n".join(lines)

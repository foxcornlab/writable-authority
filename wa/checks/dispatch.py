"""I3 — dispatch integrity.

Truth source: the set of loaded modules (and, where relevant, JIT code ranges).
Divergence: a function pointer reachable from a dispatch structure
(LdrpDllNotificationList, FLS callback chunks, WNF subscriptions) points
outside every loaded module, points into a module that fails I2, or the number
of entries grew past the recorded baseline.
"""
from __future__ import annotations

from ..findings import Finding
from ..model import Callback, Process, Snapshot, module_provenance_problem

TECH = {
    "loader_notifications": ["dll-notification-injection"],
    "fls_callbacks": ["fls-callback-injection"],
    "wnf_subscriptions": ["wnf-callback-injection"],
}

REMEDIATION = {
    "loader_notifications": "Walk LdrpDllNotificationList and attribute every callback to a module. A callback outside the module map is injected code; compare entry count against baseline.",
    "fls_callbacks": "Walk the FLS callback chunks and attribute each callback to a module; monitor cross-process writes into ntdll's writable data pages.",
    "wnf_subscriptions": "Enumerate the WNF subscription tree from the table root and attribute each subscription callback to a module; validate the subscription magic.",
}


def _scan_callbacks(p: Process, items: list[Callback], structure: str, out: list[Finding]) -> None:
    for i, cb in enumerate(items):
        mod = p.find_module(cb.addr)
        if mod is None:
            if p.in_jit(cb.addr):
                continue
            out.append(Finding(
                check=f"I3.dispatch.{structure}_outside_modules",
                severity="high", invariant="I3", pid=p.pid, process=p.name,
                structure=structure,
                message=f"{structure} entry #{i} callback {hex(cb.addr)} is outside every loaded module and outside recorded JIT ranges.",
                evidence={"callback": hex(cb.addr), "entry_index": i, "module": None},
                techniques=TECH[structure], remediation=REMEDIATION[structure],
            ))
            continue
        problem = module_provenance_problem(mod)
        if problem:
            out.append(Finding(
                check=f"I3.dispatch.{structure}_in_untrusted_module",
                severity="medium", invariant="I3", pid=p.pid, process=p.name,
                structure=structure,
                message=f"{structure} entry #{i} callback lands in '{mod.name}', which fails provenance ({problem}).",
                evidence={"callback": hex(cb.addr), "entry_index": i, "module": mod.name,
                          "module_problem": problem},
                techniques=TECH[structure], remediation=REMEDIATION[structure],
            ))


def _baseline_growth(p: Process, structure: str, observed: int, out: list[Finding]) -> None:
    if structure not in p.baseline_counts:
        return
    base = p.baseline_counts[structure]
    if observed > base:
        out.append(Finding(
            check=f"I3.dispatch.{structure}_growth",
            severity="medium", invariant="I3", pid=p.pid, process=p.name,
            structure=structure,
            message=f"{structure} count grew from baseline {base} to {observed}.",
            evidence={"baseline": base, "observed": observed},
            techniques=TECH[structure],
            remediation="A dispatch structure gained entries since baseline. Attribute the new entries and diff against the module map before assuming injection.",
        ))


def run(snap: Snapshot) -> list[Finding]:
    out: list[Finding] = []
    for p in snap.processes:
        _scan_callbacks(p, p.loader_notifications, "loader_notifications", out)
        _scan_callbacks(p, p.fls_callbacks, "fls_callbacks", out)
        _scan_callbacks(p, p.wnf_subscriptions, "wnf_subscriptions", out)

        for i, cb in enumerate(p.wnf_subscriptions):
            magic_ok = cb.raw.get("magic_ok", True)
            if not magic_ok:
                out.append(Finding(
                    check="I3.dispatch.wnf_magic_mismatch",
                    severity="high", invariant="I3", pid=p.pid, process=p.name,
                    structure="wnf_subscriptions",
                    message=f"WNF subscription entry #{i} does not carry the expected subscription magic (0xA00914).",
                    evidence={"entry_index": i, "callback": hex(cb.addr), "magic_ok": bool(magic_ok)},
                    techniques=TECH["wnf_subscriptions"], remediation=REMEDIATION["wnf_subscriptions"],
                ))

        _baseline_growth(p, "loader_notifications", len(p.loader_notifications), out)
        _baseline_growth(p, "fls_callbacks", len(p.fls_callbacks), out)
        _baseline_growth(p, "wnf_subscriptions", len(p.wnf_subscriptions), out)
    return out

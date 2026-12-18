"""I2 — provenance integrity.

Truth source: the on-disk image hash against a per-build baseline, the
Authenticode signature, and the catalog. Divergence: a loaded module's bytes do
not match what it claims to be, or a Settings handler has been substituted by a
proxy DLL that keeps the original under a sibling name.
"""
from __future__ import annotations

from ..findings import Finding
from ..model import Snapshot, is_system_path, module_provenance_problem

TECH_SHS = "fake-windows-update-injector"

REMEDIATION_HANDLER = (
    "Load Settings handlers from the component store with catalog verification and compare the "
    "mapped image hash against the manifest after mapping. Collect and hash the on-disk file."
)


def run(snap: Snapshot) -> list[Finding]:
    out: list[Finding] = []
    for p in snap.processes:
        for m in p.modules:
            problem = module_provenance_problem(m)
            if problem == "hash_mismatch":
                out.append(Finding(
                    check="I2.provenance.module_hash_mismatch",
                    severity="high", invariant="I2", pid=p.pid, process=p.name,
                    structure=f"module:{m.name}",
                    message=f"Loaded module '{m.name}' does not hash to the expected image for this build.",
                    evidence={"module": m.name, "path": m.path, "sha256": m.sha256,
                              "expected_sha256": m.expected_sha256, "signer": m.signer},
                    techniques=["fake-windows-update-injector", "uac-bypass-via-com-elevation-moniker"],
                    remediation="Compare the on-disk hash to the WinSxS catalog copy; a mismatch on a System32 module is substituted code.",
                ))
            elif problem == "unsigned_system_module":
                out.append(Finding(
                    check="I2.provenance.unsigned_system_module",
                    severity="high", invariant="I2", pid=p.pid, process=p.name,
                    structure=f"module:{m.name}",
                    message=f"Module '{m.name}' loads from a protected directory but its signature does not verify.",
                    evidence={"module": m.name, "path": m.path, "signer": m.signer, "signer_valid": m.signer_valid},
                    techniques=["fake-windows-update-injector"],
                    remediation="Unsigned code under System32/SysWOW64 should be treated as a substitution attempt.",
                ))

            if m.wx_sections > 0:
                clean_signer = m.signer_valid and problem is None
                out.append(Finding(
                    check="I2.provenance.wx_section",
                    severity="low" if clean_signer else "medium", invariant="I2",
                    pid=p.pid, process=p.name, structure=f"module:{m.name}",
                    message=f"Module '{m.name}' has {m.wx_sections} writable+executable section(s).",
                    evidence={"module": m.name, "wx_sections": m.wx_sections,
                              "signer_valid": m.signer_valid, "provenance_problem": problem},
                    techniques=["fake-windows-update-injector", "dll-notification-injection"],
                    remediation="Writable+executable sections are expected for some JIT and instrumentation engines; escalate only when provenance also fails or the section appeared after load.",
                ))

        for h in p.handlers:
            if h.proxy_sibling:
                out.append(Finding(
                    check="I2.provenance.handler_proxy_sibling",
                    severity="critical", invariant="I2", pid=p.pid, process=p.name,
                    structure=f"handler:{h.dll}",
                    message=f"Settings handler '{h.dll}' has a same-directory sibling '{h.proxy_sibling}' — the proxy-DLL substitution pattern.",
                    evidence={"handler": h.dll, "path": h.path, "proxy_sibling": h.proxy_sibling,
                              "sha256": h.sha256, "signer_valid": h.signer_valid},
                    techniques=[TECH_SHS], remediation=REMEDIATION_HANDLER,
                ))
            if h.expected_sha256 and h.sha256 and h.expected_sha256.lower() != h.sha256.lower():
                out.append(Finding(
                    check="I2.provenance.handler_hash_mismatch",
                    severity="critical", invariant="I2", pid=p.pid, process=p.name,
                    structure=f"handler:{h.dll}",
                    message=f"Settings handler '{h.dll}' hash differs from the expected image for this build.",
                    evidence={"handler": h.dll, "path": h.path, "sha256": h.sha256,
                              "expected_sha256": h.expected_sha256, "signer_valid": h.signer_valid},
                    techniques=[TECH_SHS], remediation=REMEDIATION_HANDLER,
                ))
            if not h.signer_valid:
                out.append(Finding(
                    check="I2.provenance.handler_unsigned",
                    severity="high", invariant="I2", pid=p.pid, process=p.name,
                    structure=f"handler:{h.dll}",
                    message=f"Settings handler '{h.dll}' signature does not verify.",
                    evidence={"handler": h.dll, "path": h.path, "signer_valid": h.signer_valid},
                    techniques=[TECH_SHS], remediation=REMEDIATION_HANDLER,
                ))
            if h.path and not is_system_path(h.path):
                out.append(Finding(
                    check="I2.provenance.handler_outside_system32",
                    severity="medium", invariant="I2", pid=p.pid, process=p.name,
                    structure=f"handler:{h.dll}",
                    message=f"Settings handler '{h.dll}' resolves outside a protected system directory ('{h.path}').",
                    evidence={"handler": h.dll, "path": h.path},
                    techniques=[TECH_SHS], remediation=REMEDIATION_HANDLER,
                ))
    return out

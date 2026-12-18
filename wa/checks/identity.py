"""I1 — identity consistency.

Truth source: the kernel's record of the process image. Divergence: user-mode
metadata (the PEB image path) claims a different image, a non-existent image,
or a system identity the file does not support.
"""
from __future__ import annotations

from ..findings import Finding
from ..model import (SYSTEM_BINARIES, Snapshot, basename, is_system_path, norm_path)

TECH_UAC = "uac-bypass-via-com-elevation-moniker"

REMEDIATION_PEB = (
    "Trust decisions (COM elevation, firewall, EDR allowlists) must read the kernel image path "
    "(NtQueryInformationProcess ProcessImageFileName or the section object), never "
    "PEB.ProcessParameters.ImagePathName. Treat the process as having spoofed its identity."
)


def run(snap: Snapshot) -> list[Finding]:
    out: list[Finding] = []
    for p in snap.processes:
        img = p.image
        peb = norm_path(img.peb_path)
        ker = norm_path(img.kernel_path)

        if peb and ker and peb != ker:
            out.append(Finding(
                check="I1.identity.peb_kernel_divergence",
                severity="high", invariant="I1", pid=p.pid, process=p.name,
                structure="peb.image_path_name",
                message=f"PEB image path '{img.peb_path}' differs from the kernel image path '{img.kernel_path}'.",
                evidence={"peb_path": img.peb_path, "kernel_path": img.kernel_path,
                          "disk_exists": img.disk_exists, "integrity": img.integrity},
                techniques=[TECH_UAC], remediation=REMEDIATION_PEB,
            ))

        if img.peb_path and not img.disk_exists:
            out.append(Finding(
                check="I1.identity.missing_image",
                severity="high", invariant="I1", pid=p.pid, process=p.name,
                structure="peb.image_path_name",
                message=f"Image path '{img.peb_path}' does not resolve to a file on disk.",
                evidence={"peb_path": img.peb_path, "kernel_path": img.kernel_path},
                techniques=[TECH_UAC],
                remediation="Resolve both PEB and kernel image paths to files and verify the on-disk signature before trusting the process identity.",
            ))

        if img.peb_path and is_system_path(img.peb_path) and not img.signer_valid:
            out.append(Finding(
                check="I1.identity.unsigned_system_claim",
                severity="high", invariant="I1", pid=p.pid, process=p.name,
                structure="peb.image_path_name",
                message=f"Image claims a protected system path '{img.peb_path}' but its signature does not verify.",
                evidence={"peb_path": img.peb_path, "signer": img.signer, "signer_valid": img.signer_valid},
                techniques=[TECH_UAC],
                remediation="A process masquerading under System32 without a valid signature is substituted code. Isolate and collect the on-disk file hash.",
            ))

        base = basename(img.peb_path or img.kernel_path)
        if base in SYSTEM_BINARIES and img.peb_path and not is_system_path(img.peb_path):
            out.append(Finding(
                check="I1.identity.system_basename_masquerade",
                severity="medium", invariant="I1", pid=p.pid, process=p.name,
                structure="peb.image_path_name",
                message=f"Process basename '{base}' is a system binary name but the image path '{img.peb_path}' is outside a protected directory.",
                evidence={"peb_path": img.peb_path, "kernel_path": img.kernel_path, "basename": base},
                techniques=[TECH_UAC],
                remediation="Verify the basename-only checks in allowlists against the full kernel path and signer.",
            ))
    return out

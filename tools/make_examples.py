#!/usr/bin/env python3
"""Regenerate the example snapshots in examples/.

Examples are synthetic. They are shaped like what collector/wa_collect.ps1 is
meant to emit, and are used by the test-suite and the README quickstart.
"""
from __future__ import annotations

import copy
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "examples")

NTDLL_BASE = 0x7FF8EF9C0000
NTDLL_SIZE = 0x220000
KERNEL32_BASE = 0x7FF8F0A10000
KERNEL32_SIZE = 0xB0000
KERNELBASE_BASE = 0x7FF8EFE00000
KERNELBASE_SIZE = 0x2C0000
USER32_BASE = 0x7FF8F0B20000
USER32_SIZE = 0xA0000
EXPLORER_BASE = 0x7FF6A1C00000
EXPLORER_SIZE = 0x500000
SETTINGS_BASE = 0x7FF6A3000000
SETTINGS_SIZE = 0x900000

H = {
    "ntdll": "a" * 64,
    "kernel32": "b" * 64,
    "kernelbase": "c" * 64,
    "user32": "d" * 64,
    "explorer": "e" * 64,
    "settings": "f" * 64,
    "handler": "1" * 64,
    "handler_proxy": "2" * 64,
}

MS = "Microsoft Windows"


def mod(name, base, size, path, sha, signer=MS, signer_valid=True, expected=None, wx=0):
    return {
        "name": name, "base": hex(base), "size": size, "path": path,
        "sha256": sha, "expected_sha256": sha if expected is None else expected,
        "signer": signer, "signer_valid": signer_valid, "wx_sections": wx,
    }


def explorer():
    mods = [
        mod("ntdll.dll", NTDLL_BASE, NTDLL_SIZE, r"C:\Windows\System32\ntdll.dll", H["ntdll"]),
        mod("kernel32.dll", KERNEL32_BASE, KERNEL32_SIZE, r"C:\Windows\System32\kernel32.dll", H["kernel32"]),
        mod("KERNELBASE.dll", KERNELBASE_BASE, KERNELBASE_SIZE, r"C:\Windows\System32\KERNELBASE.dll", H["kernelbase"]),
        mod("USER32.dll", USER32_BASE, USER32_SIZE, r"C:\Windows\System32\USER32.dll", H["user32"]),
        mod("explorer.exe", EXPLORER_BASE, EXPLORER_SIZE, r"C:\Windows\explorer.exe", H["explorer"]),
    ]
    return {
        "pid": 4412,
        "name": "explorer.exe",
        "image": {"peb_path": r"C:\Windows\explorer.exe", "kernel_path": r"C:\Windows\explorer.exe",
                  "disk_exists": True, "sha256": H["explorer"], "expected_sha256": H["explorer"],
                  "signer": MS, "signer_valid": True, "integrity": "medium"},
        "modules": mods,
        "loader_notifications": [
            {"callback": hex(NTDLL_BASE + 0x4A120), "context": "0x0"},
            {"callback": hex(USER32_BASE + 0x1C340), "context": "0x0"},
        ],
        "fls_callbacks": [{"index": 3, "callback": hex(KERNEL32_BASE + 0x2B140), "thread_data": True}],
        "wnf_subscriptions": [
            {"state_name": "0x418f1e3ea3bc0835", "callback": hex(NTDLL_BASE + 0x9FCE0), "magic_ok": True},
            {"state_name": "0x41950223a3bc1035", "callback": hex(NTDLL_BASE + 0x9FCE0), "magic_ok": True},
        ],
        "handlers": [],
        "baseline_counts": {"loader_notifications": 2, "fls_callbacks": 1, "wnf_subscriptions": 2},
        "jit_ranges": [],
    }


def settings():
    return {
        "pid": 2048,
        "name": "SystemSettings.exe",
        "image": {"peb_path": r"C:\Windows\System32\SystemSettings.exe",
                  "kernel_path": r"C:\Windows\System32\SystemSettings.exe",
                  "disk_exists": True, "sha256": H["settings"], "expected_sha256": H["settings"],
                  "signer": MS, "signer_valid": True, "integrity": "medium"},
        "modules": [
            mod("ntdll.dll", NTDLL_BASE, NTDLL_SIZE, r"C:\Windows\System32\ntdll.dll", H["ntdll"]),
            mod("KERNELBASE.dll", KERNELBASE_BASE, KERNELBASE_SIZE, r"C:\Windows\System32\KERNELBASE.dll", H["kernelbase"]),
            mod("SystemSettings.exe", SETTINGS_BASE, SETTINGS_SIZE, r"C:\Windows\System32\SystemSettings.exe", H["settings"]),
        ],
        "loader_notifications": [{"callback": hex(NTDLL_BASE + 0x4A120), "context": "0x0"}],
        "fls_callbacks": [],
        "wnf_subscriptions": [{"state_name": "0x418f1e3ea3bc0835", "callback": hex(NTDLL_BASE + 0x9FCE0), "magic_ok": True}],
        "handlers": [{
            "dll": "MusUpdateHandlers.dll", "path": r"C:\Windows\System32\MusUpdateHandlers.dll",
            "sha256": H["handler"], "expected_sha256": H["handler"],
            "signer_valid": True, "proxy_sibling": None,
        }],
        "baseline_counts": {"loader_notifications": 1, "fls_callbacks": 0, "wnf_subscriptions": 1},
        "jit_ranges": [],
    }


def base():
    return {
        "schema": "wa.snapshot/1",
        "captured_at": "2026-12-18T18:04:11Z",
        "boot_id": "2026-12-18T09:12:44Z",
        "build": "26100.2314",
        "generator": "tools/make_examples.py (synthetic)",
        "processes": [explorer(), settings()],
    }


def main():
    os.makedirs(OUT, exist_ok=True)
    cases = {}

    cases["clean"] = base()

    s = base()
    sh = s["processes"][1]["handlers"][0]
    sh.update({"proxy_sibling": "MusUpdateHandlers_real.dll", "sha256": H["handler_proxy"], "signer_valid": False})
    cases["substituted-dll"] = s

    s = base()
    s["processes"].append({
        "pid": 4412 + 1, "name": "svchost.exe",
        "image": {"peb_path": r"C:\Windows\System32\svchost.exe",
                  "kernel_path": r"C:\Users\v\AppData\Local\Temp\monster.exe",
                  "disk_exists": True, "sha256": H["explorer"], "expected_sha256": H["explorer"],
                  "signer": "Unsigned", "signer_valid": False, "integrity": "medium"},
        "modules": [mod("ntdll.dll", NTDLL_BASE, NTDLL_SIZE, r"C:\Windows\System32\ntdll.dll", H["ntdll"])],
        "loader_notifications": [], "fls_callbacks": [], "wnf_subscriptions": [], "handlers": [],
        "baseline_counts": {}, "jit_ranges": [],
    })
    cases["peb-spoof"] = s

    s = base()
    s["processes"][0]["loader_notifications"].append({"callback": "0x2a969120245", "context": "0x0"})
    cases["loader-injection"] = s

    s = base()
    s["processes"][0]["fls_callbacks"].append({"index": 3, "callback": "0x19aa20c0000", "thread_data": True})
    cases["fls-injection"] = s

    s = base()
    s["processes"][0]["wnf_subscriptions"].append(
        {"state_name": "0x418f1e3ea3bc0835", "callback": "0x1a2b3c0000", "magic_ok": False})
    cases["wnf-injection"] = s

    s = base()
    s["processes"][0]["jit_ranges"] = [["0x1c00000000", "0x1c00020000"]]
    s["processes"][0]["loader_notifications"].append({"callback": "0x1c00004000", "context": "0x0"})
    s["processes"][0]["baseline_counts"]["loader_notifications"] = 3
    cases["clean-jit"] = s

    s = base()
    s["processes"][0]["modules"].append(mod(
        "SentinelAgent.dll", 0x7FF8F3000000, 0x300000, r"C:\Program Files\Sentinel\SentinelAgent.dll",
        "9" * 64, signer="Sentinel Instruments", signer_valid=True, wx=2))
    cases["legit-detour"] = s

    s = base()
    s["processes"].append({
        "pid": 7312, "name": "RuntimeBroker.exe",
        "image": {"peb_path": r"C:\Windows\System32\RuntimeBroker.exe",
                  "kernel_path": r"C:\Windows\System32\RuntimeBroker.exe",
                  "disk_exists": True, "sha256": H["explorer"], "expected_sha256": H["explorer"],
                  "signer": MS, "signer_valid": True, "integrity": "medium"},
        "modules": copy.deepcopy(s["processes"][0]["modules"]),
        "loader_notifications": [], "fls_callbacks": [], "wnf_subscriptions": [], "handlers": [],
        "baseline_counts": {}, "jit_ranges": [],
        "reflection_of": {"parent_pid": 4412, "same_image_set": True,
                          "thread_start": "0x2a969120245", "image_entry": hex(EXPLORER_BASE + 0x1000)},
    })
    cases["fork-injection"] = s

    for name, doc in sorted(cases.items()):
        path = os.path.join(OUT, name + ".json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
        print("wrote", os.path.relpath(path, ROOT))


if __name__ == "__main__":
    main()

"""Typed, validated view of a wa.snapshot/1 JSON document.

Everything here is *observed* state. Nothing in this module makes a judgement
about whether the observation is good or bad; that is the checks' job.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

SCHEMA = "wa.snapshot/1"

#: Process basenames that normally live in a protected Windows directory.
#: Used only for the low-cost "masquerade" heuristic in I1.
SYSTEM_BINARIES = frozenset({
    "svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "csrss.exe",
    "smss.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dwm.exe",
    "lsaiso.exe",
})

_HEX_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")


class SchemaError(ValueError):
    """Raised when a snapshot does not conform to wa.snapshot/1."""


def parse_addr(value: Any, ctx: str = "address") -> int:
    if isinstance(value, bool):
        raise SchemaError(f"{ctx}: boolean is not an address")
    if isinstance(value, int):
        if value < 0:
            raise SchemaError(f"{ctx}: negative address")
        return value
    if isinstance(value, str):
        s = value.strip()
        if _HEX_RE.match(s):
            return int(s, 16)
        if s.isdigit():
            return int(s)
    raise SchemaError(f"{ctx}: not an address: {value!r}")


def _opt_addr(value: Any, ctx: str = "address") -> int | None:
    if value is None:
        return None
    return parse_addr(value, ctx)


def _obj(d: Any, ctx: str) -> dict:
    if not isinstance(d, dict):
        raise SchemaError(f"{ctx}: expected object")
    return d


def _need(d: dict, key: str, ctx: str, typ=None):
    if key not in d:
        raise SchemaError(f"{ctx}: missing '{key}'")
    v = d[key]
    if typ is bool:
        if not isinstance(v, bool):
            raise SchemaError(f"{ctx}.{key}: expected bool")
    elif typ is int:
        if isinstance(v, bool) or not isinstance(v, int):
            raise SchemaError(f"{ctx}.{key}: expected int")
    elif typ is not None and not isinstance(v, typ):
        raise SchemaError(f"{ctx}.{key}: expected {typ.__name__}, got {type(v).__name__}")
    return v


def _opt(d: dict, key: str, default=None):
    return d.get(key, default)


def _items(d: dict, key: str, ctx: str) -> list:
    v = d.get(key, [])
    if v is None:
        return []
    if not isinstance(v, list):
        raise SchemaError(f"{ctx}.{key}: expected list")
    return v


def norm_path(p: str | None) -> str:
    return (p or "").strip().replace("/", "\\").lower()


def basename(p: str | None) -> str:
    return norm_path(p).rsplit("\\", 1)[-1]


def is_system_path(p: str | None) -> bool:
    """True when the path looks like a protected Windows system directory."""
    n = norm_path(p)
    if not n:
        return False
    return ("\\windows\\system32\\" in n) or ("\\windows\\syswow64\\" in n) or n.startswith("\\systemroot\\system32\\")


@dataclass
class Image:
    peb_path: str | None
    kernel_path: str | None
    disk_exists: bool
    sha256: str | None
    expected_sha256: str | None
    signer: str | None
    signer_valid: bool
    integrity: str | None

    @classmethod
    def from_dict(cls, d: Any, ctx: str) -> "Image":
        d = _obj(d, ctx)
        return cls(
            peb_path=_opt(d, "peb_path"),
            kernel_path=_opt(d, "kernel_path"),
            disk_exists=bool(_opt(d, "disk_exists", True)),
            sha256=_opt(d, "sha256"),
            expected_sha256=_opt(d, "expected_sha256"),
            signer=_opt(d, "signer"),
            signer_valid=bool(_opt(d, "signer_valid", False)),
            integrity=_opt(d, "integrity"),
        )


@dataclass
class Module:
    name: str
    base: int
    size: int
    path: str | None
    sha256: str | None
    expected_sha256: str | None
    signer: str | None
    signer_valid: bool
    wx_sections: int = 0

    @property
    def end(self) -> int:
        return self.base + self.size

    def contains(self, addr: int) -> bool:
        return self.base <= addr < self.end

    @classmethod
    def from_dict(cls, d: Any, ctx: str) -> "Module":
        d = _obj(d, ctx)
        base = parse_addr(_need(d, "base", ctx), f"{ctx}.base")
        size = _need(d, "size", ctx, int)
        if size <= 0:
            raise SchemaError(f"{ctx}.size: must be positive")
        return cls(
            name=str(_need(d, "name", ctx, str)),
            base=base,
            size=size,
            path=_opt(d, "path"),
            sha256=_opt(d, "sha256"),
            expected_sha256=_opt(d, "expected_sha256"),
            signer=_opt(d, "signer"),
            signer_valid=bool(_opt(d, "signer_valid", False)),
            wx_sections=int(_opt(d, "wx_sections", 0) or 0),
        )


def module_provenance_problem(m: Module) -> str | None:
    """Return a short problem code if the module's provenance fails I2."""
    if m.expected_sha256 and m.sha256 and m.expected_sha256.lower() != m.sha256.lower():
        return "hash_mismatch"
    if is_system_path(m.path) and not m.signer_valid:
        return "unsigned_system_module"
    return None


@dataclass
class Callback:
    structure: str
    addr: int
    raw: dict = field(default_factory=dict)


@dataclass
class Handler:
    dll: str
    path: str | None
    sha256: str | None
    expected_sha256: str | None
    signer_valid: bool
    proxy_sibling: str | None

    @classmethod
    def from_dict(cls, d: Any, ctx: str) -> "Handler":
        d = _obj(d, ctx)
        return cls(
            dll=str(_need(d, "dll", ctx, str)),
            path=_opt(d, "path"),
            sha256=_opt(d, "sha256"),
            expected_sha256=_opt(d, "expected_sha256"),
            signer_valid=bool(_opt(d, "signer_valid", False)),
            proxy_sibling=_opt(d, "proxy_sibling"),
        )


@dataclass
class Reflection:
    parent_pid: int | None
    same_image_set: bool
    thread_start: int | None
    image_entry: int | None

    @classmethod
    def from_dict(cls, d: Any, ctx: str) -> "Reflection":
        d = _obj(d, ctx)
        return cls(
            parent_pid=_opt(d, "parent_pid"),
            same_image_set=bool(_opt(d, "same_image_set", False)),
            thread_start=_opt_addr(_opt(d, "thread_start"), f"{ctx}.thread_start"),
            image_entry=_opt_addr(_opt(d, "image_entry"), f"{ctx}.image_entry"),
        )


@dataclass
class Process:
    pid: int
    name: str
    image: Image
    modules: list[Module]
    loader_notifications: list[Callback]
    fls_callbacks: list[Callback]
    wnf_subscriptions: list[Callback]
    handlers: list[Handler]
    baseline_counts: dict[str, int]
    jit_ranges: list[tuple[int, int]]
    reflection: Reflection | None

    def find_module(self, addr: int) -> Module | None:
        for m in self.modules:
            if m.contains(addr):
                return m
        return None

    def in_jit(self, addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in self.jit_ranges)

    @classmethod
    def from_dict(cls, d: Any, ctx: str) -> "Process":
        d = _obj(d, ctx)
        pid = _need(d, "pid", ctx, int)
        name = str(_need(d, "name", ctx, str))
        image = Image.from_dict(_need(d, "image", ctx), f"{ctx}.image")
        modules = [Module.from_dict(x, f"{ctx}.modules[{i}]") for i, x in enumerate(_items(d, "modules", ctx))]

        def cbs(key: str) -> list[Callback]:
            out = []
            for i, x in enumerate(_items(d, key, ctx)):
                x = _obj(x, f"{ctx}.{key}[{i}]")
                addr = parse_addr(_need(x, "callback", f"{ctx}.{key}[{i}]"), f"{ctx}.{key}[{i}].callback")
                out.append(Callback(structure=key, addr=addr, raw=x))
            return out

        handlers = [Handler.from_dict(x, f"{ctx}.handlers[{i}]") for i, x in enumerate(_items(d, "handlers", ctx))]

        bc_raw = _obj(d.get("baseline_counts") or {}, f"{ctx}.baseline_counts")
        baseline_counts = {str(k): int(v) for k, v in bc_raw.items()}

        jit_ranges = []
        for i, r in enumerate(_items(d, "jit_ranges", ctx)):
            if not (isinstance(r, (list, tuple)) and len(r) == 2):
                raise SchemaError(f"{ctx}.jit_ranges[{i}]: expected [lo, hi]")
            lo = parse_addr(r[0], f"{ctx}.jit_ranges[{i}][0]")
            hi = parse_addr(r[1], f"{ctx}.jit_ranges[{i}][1]")
            if hi <= lo:
                raise SchemaError(f"{ctx}.jit_ranges[{i}]: hi must exceed lo")
            jit_ranges.append((lo, hi))

        refl = Reflection.from_dict(d["reflection_of"], f"{ctx}.reflection_of") if d.get("reflection_of") else None

        return cls(pid=pid, name=name, image=image, modules=modules,
                   loader_notifications=cbs("loader_notifications"),
                   fls_callbacks=cbs("fls_callbacks"),
                   wnf_subscriptions=cbs("wnf_subscriptions"),
                   handlers=handlers, baseline_counts=baseline_counts,
                   jit_ranges=jit_ranges, reflection=refl)


@dataclass
class Snapshot:
    schema: str
    captured_at: str
    boot_id: str
    build: str
    processes: list[Process]
    raw: dict = field(default_factory=dict)

    def process(self, pid: int) -> Process | None:
        for p in self.processes:
            if p.pid == pid:
                return p
        return None


def parse_snapshot(raw: Any) -> Snapshot:
    d = _obj(raw, "snapshot")
    schema = _need(d, "schema", "snapshot", str)
    if schema != SCHEMA:
        raise SchemaError(f"snapshot.schema: unsupported version {schema!r} (expected {SCHEMA!r})")
    boot_id = _need(d, "boot_id", "snapshot", str)
    if not boot_id.strip():
        raise SchemaError("snapshot.boot_id: must not be empty")
    captured_at = str(d.get("captured_at", ""))
    build = str(d.get("build", ""))
    plist = d.get("processes")
    if not isinstance(plist, list) or not plist:
        raise SchemaError("snapshot.processes: expected a non-empty list")
    procs = [Process.from_dict(x, f"processes[{i}]") for i, x in enumerate(plist)]
    pids = [p.pid for p in procs]
    if len(set(pids)) != len(pids):
        raise SchemaError("snapshot.processes: duplicate pid")
    return Snapshot(schema=schema, captured_at=captured_at, boot_id=boot_id, build=build, processes=procs, raw=d)

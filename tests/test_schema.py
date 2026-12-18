import copy

import pytest

from wa.engine import analyze
from wa.model import SchemaError, basename, is_system_path, parse_addr


def test_clean_example_has_no_findings(example, run):
    snap, findings = run(example("clean"))
    assert snap.schema == "wa.snapshot/1"
    assert [p.name for p in snap.processes] == ["explorer.exe", "SystemSettings.exe"]
    assert findings == []


def test_parse_addr_variants():
    assert parse_addr("0x2a969120245") == 0x2A969120245
    assert parse_addr(1234) == 1234
    assert parse_addr("1234") == 1234
    with pytest.raises(SchemaError):
        parse_addr("not-an-address")
    with pytest.raises(SchemaError):
        parse_addr(True)
    with pytest.raises(SchemaError):
        parse_addr(-1)


@pytest.mark.parametrize("mutate, needle", [
    (lambda d: d.update(schema="wa.snapshot/2"), "unsupported version"),
    (lambda d: d.pop("schema"), "missing 'schema'"),
    (lambda d: d.update(boot_id=""), "boot_id"),
    (lambda d: d.update(processes=[]), "non-empty list"),
    (lambda d: d["processes"][0].pop("pid"), "missing 'pid'"),
    (lambda d: d["processes"][0]["modules"][0].update(base="zzz"), "not an address"),
    (lambda d: d["processes"][0]["modules"][0].update(size=0), "positive"),
    (lambda d: d["processes"][1].update(pid=d["processes"][0]["pid"]), "duplicate pid"),
    (lambda d: d["processes"][0].update(jit_ranges=[["0x100", "0x100"]]), "hi must exceed lo"),
])
def test_invalid_snapshots_rejected(example, mutate, needle):
    doc = example("clean")
    mutate(doc)
    with pytest.raises(SchemaError) as ei:
        analyze(doc)
    assert needle.lower() in str(ei.value).lower()


def test_path_helpers():
    assert is_system_path(r"C:\Windows\System32\ntdll.dll")
    assert is_system_path(r"c:/windows/syswow64/x.dll")
    assert not is_system_path(r"C:\Windows\explorer.exe")
    assert basename(r"C:\Windows\System32\ntdll.dll") == "ntdll.dll"
    assert basename("") == ""


def test_missing_optional_collections_default_empty(example, run):
    doc = example("clean")
    for key in ("loader_notifications", "fls_callbacks", "wnf_subscriptions", "handlers",
                "baseline_counts", "jit_ranges"):
        doc["processes"][0].pop(key, None)
    snap, findings = run(doc)
    assert len(snap.processes) == 2
    assert findings == []

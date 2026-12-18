def test_handler_proxy_sibling_is_critical(example, run):
    _, findings = run(example("substituted-dll"))
    crit = [f for f in findings if f.severity == "critical"]
    checks = {f.check for f in crit}
    assert "I2.provenance.handler_proxy_sibling" in checks
    assert "I2.provenance.handler_hash_mismatch" in checks
    for f in crit:
        assert f.invariant == "I2"
        assert "fake-windows-update-injector" in f.techniques
        assert f.pid == 2048 and f.process == "SystemSettings.exe"


def test_handler_unsigned(example, run, checks_of):
    doc = example("clean")
    doc["processes"][1]["handlers"][0]["signer_valid"] = False
    _, findings = run(doc)
    assert "I2.provenance.handler_unsigned" in checks_of(findings)


def test_handler_outside_system32(example, run, checks_of):
    doc = example("clean")
    doc["processes"][1]["handlers"][0]["path"] = r"C:\Users\v\AppData\Local\Temp\MusUpdateHandlers.dll"
    _, findings = run(doc)
    assert "I2.provenance.handler_outside_system32" in checks_of(findings)


def test_module_hash_mismatch_high(example, run, checks_of):
    doc = example("clean")
    doc["processes"][0]["modules"][0]["sha256"] = "0" * 64
    _, findings = run(doc)
    f = next(f for f in findings if f.check == "I2.provenance.module_hash_mismatch")
    assert f.severity == "high" and f.invariant == "I2"


def test_unsigned_system_module_high(example, run, checks_of):
    doc = example("clean")
    doc["processes"][0]["modules"][0]["signer_valid"] = False
    _, findings = run(doc)
    assert "I2.provenance.unsigned_system_module" in checks_of(findings)


def test_wx_section_severity_depends_on_provenance(example, run):
    # signed, provenance-consistent module: low (JIT/instrumentation is legitimate)
    _, findings = run(example("legit-detour"))
    low = [f for f in findings if f.check == "I2.provenance.wx_section"]
    assert len(low) == 1 and low[0].severity == "low"
    assert low[0].evidence["module"] == "SentinelAgent.dll"

    # unsigned module with WX: medium
    doc = example("clean")
    doc["processes"][0]["modules"].append({
        "name": "Helper.dll", "base": "0x7ff900000000", "size": 65536,
        "path": r"C:\Program Files\X\Helper.dll", "sha256": "1" * 64, "expected_sha256": "1" * 64,
        "signer": None, "signer_valid": False, "wx_sections": 1,
    })
    _, findings2 = run(doc)
    wx = [f for f in findings2 if f.check == "I2.provenance.wx_section"]
    assert len(wx) == 1 and wx[0].severity == "medium"


def test_clean_has_no_provenance_findings(example, run):
    _, findings = run(example("clean"))
    assert not [f for f in findings if f.invariant == "I2"]

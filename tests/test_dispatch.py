def test_loader_callback_outside_modules_and_growth(example, run, checks_of):
    _, findings = run(example("loader-injection"))
    checks = checks_of(findings)
    assert "I3.dispatch.loader_notifications_outside_modules" in checks
    assert "I3.dispatch.loader_notifications_growth" in checks
    f = next(f for f in findings if f.check.endswith("_outside_modules"))
    assert f.severity == "high" and f.invariant == "I3"
    assert f.structure == "loader_notifications"
    assert f.evidence["callback"] == "0x2a969120245"
    assert f.techniques == ["dll-notification-injection"]


def test_fls_callback_outside_modules(example, run, checks_of):
    _, findings = run(example("fls-injection"))
    f = next(f for f in findings if f.check == "I3.dispatch.fls_callbacks_outside_modules")
    assert f.severity == "high"
    assert f.evidence["callback"] == "0x19aa20c0000"
    assert f.techniques == ["fls-callback-injection"]


def test_wnf_callback_outside_modules_and_magic(example, run, checks_of):
    _, findings = run(example("wnf-injection"))
    checks = checks_of(findings)
    assert "I3.dispatch.wnf_subscriptions_outside_modules" in checks
    assert "I3.dispatch.wnf_magic_mismatch" in checks
    assert "I3.dispatch.wnf_subscriptions_growth" in checks


def test_jit_range_suppresses_false_positive(example, run):
    _, findings = run(example("clean-jit"))
    assert findings == []


def test_callback_in_untrusted_module_is_medium(example, run, checks_of):
    doc = example("clean")
    doc["processes"][0]["modules"][0]["sha256"] = "0" * 64  # ntdll hash mismatch
    # ntdll callbacks now land in a module that fails provenance
    _, findings = run(doc)
    f = [x for x in findings if x.check == "I3.dispatch.loader_notifications_in_untrusted_module"]
    assert f and f[0].severity == "medium"
    assert f[0].evidence["module"] == "ntdll.dll"
    assert f[0].evidence["module_problem"] == "hash_mismatch"


def test_callback_in_third_party_unsigned_module_is_not_flagged(example, run):
    # a legitimately unsigned third-party DLL outside System32 registers callbacks
    doc = example("clean")
    doc["processes"][0]["modules"].append({
        "name": "vendor.dll", "base": "0x7ff900000000", "size": 65536,
        "path": r"C:\Program Files\Vendor\vendor.dll", "sha256": "1" * 64,
        "expected_sha256": "1" * 64, "signer": None, "signer_valid": False, "wx_sections": 0,
    })
    doc["processes"][0]["fls_callbacks"][0]["callback"] = "0x7ff900001234"
    _, findings = run(doc)
    assert findings == []


def test_baseline_absent_means_no_growth_finding(example, run, checks_of):
    doc = example("clean")
    doc["processes"][0]["loader_notifications"].append({"callback": "0x2a969120245", "context": "0x0"})
    doc["processes"][0]["baseline_counts"] = {}
    _, findings = run(doc)
    checks = checks_of(findings)
    assert "I3.dispatch.loader_notifications_outside_modules" in checks
    assert "I3.dispatch.loader_notifications_growth" not in checks


def test_clean_has_no_dispatch_findings(example, run):
    _, findings = run(example("clean"))
    assert not [f for f in findings if f.invariant == "I3"]

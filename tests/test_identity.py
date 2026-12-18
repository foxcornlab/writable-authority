from wa.findings import SEVERITIES


def test_peb_spoof_is_high_identity(example, run, checks_of):
    snap, findings = run(example("peb-spoof"))
    mine = [f for f in findings if f.pid == 4413]
    f = next(f for f in mine if f.check == "I1.identity.peb_kernel_divergence")
    assert f.severity == "high"
    assert f.invariant == "I1"
    assert f.techniques == ["uac-bypass-via-com-elevation-moniker"]
    assert f.evidence["peb_path"].endswith("svchost.exe")
    assert f.evidence["kernel_path"].endswith("monster.exe")
    assert "I1.identity.peb_kernel_divergence" in checks_of(findings)


def test_clean_has_no_identity_findings(example, run):
    _, findings = run(example("clean"))
    assert not [f for f in findings if f.invariant == "I1"]


def test_missing_image_is_flagged(example, run, checks_of):
    doc = example("clean")
    doc["processes"][0]["image"]["disk_exists"] = False
    _, findings = run(doc)
    assert "I1.identity.missing_image" in checks_of(findings)


def test_unsigned_system_claim(example, run, checks_of):
    doc = example("clean")
    doc["processes"][0]["image"].update(
        peb_path=r"C:\Windows\System32\lsass.exe", signer_valid=False, signer="Unsigned")
    _, findings = run(doc)
    checks = checks_of(findings)
    assert "I1.identity.unsigned_system_claim" in checks
    # basename masquerade must NOT fire because lsass.exe is in System32 (expected location)
    assert "I1.identity.system_basename_masquerade" not in checks


def test_system_basename_masquerade(example, run, checks_of):
    doc = example("clean")
    doc["processes"][0]["image"].update(
        peb_path=r"C:\Users\v\Downloads\svchost.exe", kernel_path=r"C:\Users\v\Downloads\svchost.exe",
        disk_exists=True, signer_valid=True, signer="Contoso")
    _, findings = run(doc)
    checks = checks_of(findings)
    assert "I1.identity.system_basename_masquerade" in checks
    f = next(f for f in findings if f.check == "I1.identity.system_basename_masquerade")
    assert f.severity == "medium"


def test_severity_is_known(example, run):
    for name in ("clean", "peb-spoof", "substituted-dll"):
        _, findings = run(example(name))
        for f in findings:
            assert f.severity in SEVERITIES

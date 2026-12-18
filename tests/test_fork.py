def test_reflection_entrypoint_divergence(example, run):
    _, findings = run(example("fork-injection"))
    f = next(f for f in findings if f.check == "I3prime.fork.entrypoint_divergence")
    assert f.severity == "high" and f.invariant == "I3'"
    assert f.pid == 7312
    assert f.evidence["parent_pid"] == 4412
    assert f.evidence["thread_start"] == "0x2a969120245"
    assert f.techniques == ["process-injection-via-rtlcreateprocessreflection"]


def test_reflection_with_matching_entrypoint_is_clean(example, run):
    doc = example("fork-injection")
    refl = doc["processes"][2]["reflection_of"]
    refl["thread_start"] = refl["image_entry"]
    _, findings = run(doc)
    assert not [f for f in findings if f.invariant == "I3'"]


def test_incomplete_reflection_evidence_is_info(example, run):
    doc = example("fork-injection")
    doc["processes"][2]["reflection_of"].pop("thread_start")
    _, findings = run(doc)
    f = [x for x in findings if x.check == "I3prime.fork.incomplete_evidence"]
    assert f and f[0].severity == "info"


def test_clean_has_no_fork_findings(example, run):
    _, findings = run(example("clean"))
    assert not [f for f in findings if f.invariant == "I3'"]

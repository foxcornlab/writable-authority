import json
import os

from wa import __version__
from wa.cli import main
from wa.report import exit_code, to_json, to_markdown

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(ROOT, "examples")


def test_version(capsys):
    assert main(["version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_clean_exit_zero(capsys):
    assert main(["analyze", os.path.join(EX, "clean.json"), "--fail-on", "high"]) == 0
    out = capsys.readouterr().out
    assert "No findings" in out


def test_substituted_exits_nonzero_and_markdown(capsys):
    rc = main(["analyze", os.path.join(EX, "substituted-dll.json"), "--fail-on", "high"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "critical" in out
    assert "I2.provenance.handler_proxy_sibling" in out
    assert "fake-windows-update-injector" in out


def test_fail_on_threshold(capsys):
    # legit-detour only has a low finding: default fail-on high => 0; fail-on low => 1
    assert main(["analyze", os.path.join(EX, "legit-detour.json")]) == 0
    capsys.readouterr()
    assert main(["analyze", os.path.join(EX, "legit-detour.json"), "--fail-on", "low"]) == 1
    capsys.readouterr()
    assert main(["analyze", os.path.join(EX, "legit-detour.json"), "--fail-on", "none"]) == 0
    capsys.readouterr()


def test_json_format_and_schema(capsys):
    rc = main(["analyze", os.path.join(EX, "wnf-injection.json"), "--format", "json", "--fail-on", "none"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["schema"] == "wa.report/1"
    assert doc["counts"]["high"] >= 2
    assert any(f["check"] == "I3.dispatch.wnf_magic_mismatch" for f in doc["findings"])


def test_out_file(tmp_path, capsys):
    target = tmp_path / "report.md"
    rc = main(["analyze", os.path.join(EX, "peb-spoof.json"), "--out", str(target)])
    assert rc == 1
    assert "peb_kernel_divergence" in target.read_text(encoding="utf-8")
    assert capsys.readouterr().out == ""


def test_bad_inputs_return_2(tmp_path, capsys):
    assert main(["analyze", str(tmp_path / "missing.json")]) == 2
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["analyze", str(bad)]) == 2
    capsys.readouterr()
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"schema": "wa.snapshot/9"}), encoding="utf-8")
    assert main(["analyze", str(wrong)]) == 2
    assert "rejected" in capsys.readouterr().err


def test_report_helpers(example, run):
    snap, findings = run(example("loader-injection"))
    md = to_markdown(snap, findings)
    assert md.startswith("# writable-authority report")
    js = to_json(snap, findings)
    assert js["counts"]["high"] >= 1
    assert exit_code(findings, "none") == 0

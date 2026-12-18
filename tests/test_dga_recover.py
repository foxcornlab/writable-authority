import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import dga_recover as dga  # noqa: E402


def test_generator_is_deterministic_and_domain_shaped():
    a = dga.generate_day(0x5A17, 0)
    b = dga.generate_day(0x5A17, 0)
    c = dga.generate_day(0x5A17, 1)
    assert a == b and len(a) == 16 and a != c
    for dom in a:
        label, tld = dom.rsplit(".", 1)
        assert len(label) == dga.LABEL_LEN
        assert set(label) <= set(dga.ALPHABET)
        assert tld in dga.TLDS


def test_seed_recovery_from_partial_observation():
    hidden = 0x5A17
    observed = {d: dga.generate_day(hidden, d)[:8] for d in (0, 1, 2)}
    assert dga.recover_seed(observed, max_seed=1 << 16) == hidden


def test_recovered_seed_predicts_unseen_days():
    hidden = 0x1234
    observed = {0: dga.generate_day(hidden, 0)[:4], 1: dga.generate_day(hidden, 1)[:4]}
    seed = dga.recover_seed(observed, max_seed=1 << 16)
    assert seed == hidden
    assert dga.generate_day(seed, 5) == dga.generate_day(hidden, 5)


def test_inconsistent_observations_return_none():
    observed = {0: ["notarealdomainxxxx.com"], 1: dga.generate_day(1, 1)[:4]}
    assert dga.recover_seed(observed, max_seed=4096) is None


def test_demo_cli_runs(capsys):
    assert dga.main(["demo", "--seed", "23063", "--max-seed", "65536"]) == 0
    out = capsys.readouterr().out
    assert "recovered seed" in out and "MATCH" in out
    assert "predicted day 4" in out


def test_recover_and_predict_cli(capsys):
    doms = ",".join(dga.generate_day(77, 0)[:5])
    assert dga.main(["recover", "--day", "0", "--domains", doms, "--max-seed", "65536"]) == 0
    assert capsys.readouterr().out.strip() == "77"
    assert dga.main(["predict", "--seed", "77", "--days", "2", "3", "--show", "2"]) == 0
    out = capsys.readouterr().out
    assert "day 2:" in out and "day 3:" in out

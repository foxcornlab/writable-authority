import copy
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from wa.engine import analyze  # noqa: E402


def load_example(name: str) -> dict:
    with open(os.path.join(ROOT, "examples", name + ".json"), "r", encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture
def example():
    return lambda name: copy.deepcopy(load_example(name))


@pytest.fixture
def run():
    def _run(doc):
        return analyze(copy.deepcopy(doc))
    return _run


@pytest.fixture
def checks_of():
    def _checks(findings):
        return [f.check for f in findings]
    return _checks

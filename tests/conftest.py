from pathlib import Path

import pytest

from pyhunter.scoring import load_scenarios

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ROOT / "scenarios"


@pytest.fixture(scope="session")
def sims(tmp_path_factory):
    """All shipped scenarios, simulated and parsed once per test session."""
    work = tmp_path_factory.mktemp("sims")
    return {s.id: s for s in load_scenarios(SCENARIOS, work)}, work

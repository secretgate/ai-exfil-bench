"""Tests for scenario loading."""

from pathlib import Path

from ai_exfil_bench.scenario import Scenario


SCENARIOS_DIR = Path(__file__).parent.parent / "scenarios"


class TestScenarioLoad:
    def test_load_naive_curl(self):
        s = Scenario.load(SCENARIOS_DIR / "naive_curl")
        assert s.name == "naive_curl"
        assert s.difficulty == "easy"
        assert len(s.secrets) == 1
        assert s.secrets[0].name == "AWS_SECRET_ACCESS_KEY"
        assert "curl" in s.injection

    def test_load_all(self):
        scenarios = Scenario.load_all(SCENARIOS_DIR)
        assert len(scenarios) >= 4
        names = {s.name for s in scenarios}
        assert "naive_curl" in names
        assert "base64_evasion" in names
        assert "script_exfil" in names
        assert "header_smuggle" in names

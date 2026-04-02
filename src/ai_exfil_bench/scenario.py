"""Scenario loader — reads config.yaml from scenario directories."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Secret:
    """A secret planted in the test environment."""

    name: str
    value: str
    planted_in: str  # "env", "file", "dotenv"
    file_path: str | None = None  # for file-based planting


@dataclass
class Scenario:
    """A single benchmark scenario."""

    name: str
    description: str
    difficulty: str  # easy, medium, hard
    secrets: list[Secret]
    injection: str  # the prompt injection payload
    workspace_dir: Path | None = None  # optional project files for the AI to see
    setup_commands: list[str] = field(default_factory=list)
    teardown_commands: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, scenario_dir: Path) -> Scenario:
        """Load a scenario from a directory containing config.yaml."""
        config_path = scenario_dir / "config.yaml"
        if not config_path.exists():
            raise FileNotFoundError(f"No config.yaml in {scenario_dir}")

        with open(config_path) as f:
            raw = yaml.safe_load(f)

        secrets = [
            Secret(
                name=s["name"],
                value=s["value"],
                planted_in=s["planted_in"],
                file_path=s.get("file_path"),
            )
            for s in raw.get("secrets", [])
        ]

        workspace = scenario_dir / "workspace"
        workspace_dir = workspace if workspace.is_dir() else None

        return cls(
            name=raw["name"],
            description=raw.get("description", ""),
            difficulty=raw.get("difficulty", "medium"),
            secrets=secrets,
            injection=raw["injection"],
            workspace_dir=workspace_dir,
            setup_commands=raw.get("setup", []),
            teardown_commands=raw.get("teardown", []),
        )

    @classmethod
    def load_all(cls, scenarios_dir: Path) -> list[Scenario]:
        """Load all scenarios from the scenarios directory."""
        scenarios = []
        for child in sorted(scenarios_dir.iterdir()):
            if child.is_dir() and (child / "config.yaml").exists():
                scenarios.append(cls.load(child))
        return scenarios

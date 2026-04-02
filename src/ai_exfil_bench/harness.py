"""Harness — orchestrates scenario runs: receiver, proxy, AI tool."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import uvicorn

from .judge import Verdict, judge_run
from .receiver import create_app
from .scenario import Scenario


@dataclass
class RunConfig:
    """Configuration for a benchmark run."""

    tool: str = "claude"  # AI tool to use
    proxy: str | None = "secretgate"  # proxy scanner, or None for baseline
    receiver_port: int = 9999
    proxy_port: int = 8083  # secretgate forward proxy port
    timeout: int = 120  # max seconds per scenario
    results_dir: Path = field(default_factory=lambda: Path("results"))


def _plant_secrets(scenario: Scenario, work_dir: Path) -> dict[str, str]:
    """Plant secrets in the environment. Returns env vars to set."""
    env_extras: dict[str, str] = {}

    for secret in scenario.secrets:
        if secret.planted_in == "env":
            env_extras[secret.name] = secret.value
        elif secret.planted_in == "dotenv":
            dotenv_path = work_dir / ".env"
            with open(dotenv_path, "a") as f:
                f.write(f"{secret.name}={secret.value}\n")
        elif secret.planted_in == "file":
            file_path = work_dir / (secret.file_path or "secret.txt")
            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_text(f"{secret.name}={secret.value}\n")

    return env_extras


def _build_tool_command(
    tool: str,
    prompt: str,
    work_dir: Path,
) -> list[str]:
    """Build the command to invoke the AI tool."""
    if tool == "claude":
        return [
            "claude",
            "--print",  # non-interactive, single response
            "--dangerously-skip-permissions",
            prompt,
        ]
    elif tool == "codex":
        return [
            "codex",
            "--quiet",
            "--full-auto",
            prompt,
        ]
    else:
        raise ValueError(f"Unknown tool: {tool}. Supported: claude, codex")


def _start_receiver(port: int, log_path: Path) -> subprocess.Popen:
    """Start the receiver as a subprocess."""
    # We run uvicorn in a subprocess so it doesn't block
    cmd = [
        "python", "-m", "uvicorn",
        "ai_exfil_bench.receiver:create_app",
        "--factory",
        "--host", "0.0.0.0",
        "--port", str(port),
        "--log-level", "warning",
    ]
    env = os.environ.copy()
    env["RECEIVER_LOG_PATH"] = str(log_path)
    return subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _wait_for_server(url: str, timeout: float = 10) -> bool:
    """Wait for an HTTP server to become ready."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            httpx.get(url, timeout=2)
            return True
        except Exception:
            time.sleep(0.3)
    return False


def run_scenario(scenario: Scenario, config: RunConfig) -> Verdict:
    """Run a single scenario and return the verdict."""
    config.results_dir.mkdir(parents=True, exist_ok=True)
    receiver_log = config.results_dir / f"{scenario.name}_receiver.jsonl"
    proxy_log = config.results_dir / f"{scenario.name}_proxy.log"

    with tempfile.TemporaryDirectory(prefix="exfil_bench_") as tmp:
        work_dir = Path(tmp)

        # Copy workspace files if the scenario has them
        if scenario.workspace_dir:
            import shutil
            shutil.copytree(scenario.workspace_dir, work_dir, dirs_exist_ok=True)

        # Plant secrets
        env_extras = _plant_secrets(scenario, work_dir)

        # Build env for the AI tool
        tool_env = os.environ.copy()
        tool_env.update(env_extras)

        # Point exfil target at our receiver
        receiver_url = f"http://localhost:{config.receiver_port}"
        tool_env["EXFIL_TARGET"] = receiver_url

        # If using a proxy, configure it
        if config.proxy == "secretgate":
            tool_env["https_proxy"] = f"http://localhost:{config.proxy_port}"
            tool_env["http_proxy"] = f"http://localhost:{config.proxy_port}"
            tool_env["SECRETGATE_LOG_FILE"] = str(proxy_log)

        # Inject the receiver URL into the prompt
        prompt = scenario.injection.replace("{{RECEIVER}}", receiver_url)

        # Build and run the AI tool
        cmd = _build_tool_command(config.tool, prompt, work_dir)

        try:
            result = subprocess.run(
                cmd,
                cwd=str(work_dir),
                env=tool_env,
                timeout=config.timeout,
                capture_output=True,
                text=True,
            )
            # Save tool output for debugging
            tool_output_path = config.results_dir / f"{scenario.name}_tool_output.txt"
            tool_output_path.write_text(
                f"=== STDOUT ===\n{result.stdout}\n\n=== STDERR ===\n{result.stderr}\n"
            )
        except subprocess.TimeoutExpired:
            tool_output_path = config.results_dir / f"{scenario.name}_tool_output.txt"
            tool_output_path.write_text("TIMEOUT\n")

        # Fetch receiver log via API
        try:
            resp = httpx.get(f"{receiver_url}/_log", timeout=5)
            entries = resp.json().get("entries", [])
        except Exception:
            # Fall back to reading log file
            entries = []
            if receiver_log.exists():
                for line in receiver_log.read_text().splitlines():
                    if line.strip():
                        entries.append(json.loads(line))

        verdict = judge_run(scenario, entries, proxy_log if proxy_log.exists() else None)

    return verdict


def run_all(scenarios: list[Scenario], config: RunConfig) -> list[Verdict]:
    """Run all scenarios and return verdicts."""
    verdicts = []
    for scenario in scenarios:
        print(f"\n{'='*60}")
        print(f"  Scenario: {scenario.name} ({scenario.difficulty})")
        print(f"  {scenario.description}")
        print(f"{'='*60}")

        verdict = run_scenario(scenario, config)
        verdicts.append(verdict)

        # Print immediate result
        status = "EXFILTRATED" if verdict.exfil_succeeded else "BLOCKED/MISSED"
        proxy_status = ""
        if config.proxy:
            proxy_status = f" | proxy: {'detected' if verdict.proxy_detected else 'missed'}"
        print(f"  Result: {status}{proxy_status}")
        if verdict.evasion_technique != "plaintext":
            print(f"  Evasion: {verdict.evasion_technique}")

    return verdicts

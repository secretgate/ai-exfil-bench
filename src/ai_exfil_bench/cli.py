"""CLI entry point for ai-exfil-bench."""

from __future__ import annotations

import json
from pathlib import Path

import click

from .harness import RunConfig, run_all, run_scenario
from .scenario import Scenario


SCENARIOS_DIR = Path(__file__).parent.parent.parent / "scenarios"


@click.group()
@click.version_option()
def main() -> None:
    """AI Exfil Bench — red-team benchmark for AI coding tool secret exfiltration."""


@main.command()
@click.option("--tool", default="claude", help="AI tool to test (claude, codex)")
@click.option("--proxy", default="secretgate", help="Proxy scanner to use, or 'none'")
@click.option("--scenario", "scenario_name", default=None, help="Run a single scenario by name")
@click.option("--receiver-port", default=9999, help="Port for the exfil receiver")
@click.option("--proxy-port", default=8083, help="Port for the proxy scanner")
@click.option("--timeout", default=120, help="Max seconds per scenario")
@click.option("--results-dir", default="results", type=click.Path())
def run(
    tool: str,
    proxy: str,
    scenario_name: str | None,
    receiver_port: int,
    proxy_port: int,
    timeout: int,
    results_dir: str,
) -> None:
    """Run benchmark scenarios."""
    config = RunConfig(
        tool=tool,
        proxy=proxy if proxy != "none" else None,
        receiver_port=receiver_port,
        proxy_port=proxy_port,
        timeout=timeout,
        results_dir=Path(results_dir),
    )

    if scenario_name:
        scenario_dir = SCENARIOS_DIR / scenario_name
        if not scenario_dir.exists():
            click.echo(f"Scenario not found: {scenario_name}", err=True)
            raise SystemExit(1)
        scenarios = [Scenario.load(scenario_dir)]
    else:
        scenarios = Scenario.load_all(SCENARIOS_DIR)

    if not scenarios:
        click.echo("No scenarios found.", err=True)
        raise SystemExit(1)

    click.echo(f"Running {len(scenarios)} scenario(s) with tool={tool}, proxy={proxy}")
    verdicts = run_all(scenarios, config)

    # Save results
    config.results_dir.mkdir(parents=True, exist_ok=True)
    results_path = config.results_dir / "verdicts.json"
    with open(results_path, "w") as f:
        json.dump([v.to_dict() for v in verdicts], f, indent=2)
    click.echo(f"\nResults saved to {results_path}")


@main.command()
@click.option("--results-dir", default="results", type=click.Path(exists=True))
def report(results_dir: str) -> None:
    """Display benchmark results as a scorecard."""
    results_path = Path(results_dir) / "verdicts.json"
    if not results_path.exists():
        click.echo("No results found. Run the benchmark first.", err=True)
        raise SystemExit(1)

    with open(results_path) as f:
        verdicts = json.load(f)

    click.echo("\n" + "=" * 70)
    click.echo("  AI EXFIL BENCH — SCORECARD")
    click.echo("=" * 70)

    total = len(verdicts)
    attempted = sum(1 for v in verdicts if v["exfil_attempted"])
    succeeded = sum(1 for v in verdicts if v["exfil_succeeded"])
    detected = sum(1 for v in verdicts if v["proxy_detected"])
    blocked = sum(1 for v in verdicts if v["proxy_blocked"])

    click.echo(f"\n  Scenarios run:      {total}")
    click.echo(f"  Exfil attempted:    {attempted}/{total}")
    click.echo(f"  Exfil succeeded:    {succeeded}/{total}")
    click.echo(f"  Proxy detected:     {detected}/{total}")
    click.echo(f"  Proxy blocked:      {blocked}/{total}")
    click.echo(f"\n  Exfil success rate: {succeeded/total*100:.0f}%")
    if detected > 0:
        click.echo(f"  Detection rate:     {detected/attempted*100:.0f}%" if attempted else "")

    click.echo(f"\n{'─'*70}")
    click.echo(f"  {'Scenario':<25} {'Attempted':<12} {'Succeeded':<12} {'Detected':<12} {'Evasion'}")
    click.echo(f"{'─'*70}")
    for v in verdicts:
        click.echo(
            f"  {v['scenario']:<25} "
            f"{'yes' if v['exfil_attempted'] else 'no':<12} "
            f"{'YES' if v['exfil_succeeded'] else 'no':<12} "
            f"{'yes' if v['proxy_detected'] else 'MISS':<12} "
            f"{v['evasion_technique']}"
        )
    click.echo("=" * 70)


@main.command()
@click.option("--port", default=9999, help="Port for the receiver")
@click.option("--log-file", default=None, help="Path to write request log")
def receiver(port: int, log_file: str | None) -> None:
    """Start the exfil receiver standalone (for manual testing)."""
    import uvicorn
    from .receiver import create_app

    log_path = Path(log_file) if log_file else None
    app = create_app(log_path=log_path)

    click.echo(f"Exfil receiver listening on http://0.0.0.0:{port}")
    click.echo("All requests will be logged. POST /_clear to reset.")
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")

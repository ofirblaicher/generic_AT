"""CLI entry point.

Usage:
    alert-investigator                    # pull all items from the default dataset
    alert-investigator --limit 1          # pull just one
    alert-investigator --item-id ID       # re-run a specific alert
    alert-investigator --dataset NAME     # use a different dataset
    alert-investigator --inline FILE      # skip Langfuse, read raw alert JSON from a file
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import anyio
import click
from dotenv import load_dotenv

from .langfuse_client import (
    AlertItem,
    alert_as_prompt,
    dataset_item_to_prompt,
    get_langfuse,
    parse_verdict_json,
)
from .orchestrator import investigate_alert


def _print_event(ev: dict) -> None:
    """Render one orchestrator event to stderr-style progress output."""
    t = ev.get("type")
    if t == "text":
        text = (ev.get("text") or "").rstrip()
        if text:
            click.echo(text)
    elif t == "tool_use":
        click.secho(
            f"  → tool: {ev.get('tool')}  args={json.dumps(ev.get('input'), default=str)[:200]}",
            fg="cyan",
            err=True,
        )
    elif t == "result":
        click.secho(
            f"  ✓ done: {ev.get('num_turns')} turns, "
            f"{ev.get('duration_ms')}ms, ${ev.get('total_cost_usd') or 0:.4f}",
            fg="green",
            err=True,
        )


async def _stream_investigation(prompt: str, label: str) -> tuple[str, dict[str, Any]]:
    """Run one investigation, stream events to stdout, return (verdict_text, result_meta)."""
    click.secho(f"\n=== Investigating {label} ===", fg="yellow", err=True, bold=True)
    last_text = ""
    result_meta: dict[str, Any] = {}
    async for ev in investigate_alert(prompt):
        _print_event(ev)
        if ev.get("type") == "text" and ev.get("text"):
            last_text = ev["text"]
        elif ev.get("type") == "result":
            result_meta = {
                k: ev.get(k) for k in ("duration_ms", "total_cost_usd", "num_turns")
            }
            if ev.get("result"):
                last_text = ev["result"]
    return last_text, result_meta


async def _run_inline(payload_text: str) -> None:
    fake = AlertItem(item_id="inline", dataset_name="inline", payload=payload_text, expected=None)
    await _stream_investigation(alert_as_prompt(fake), fake.item_id)


def _expected_primary_assessment(expected: Any) -> str | None:
    """Pull `primary_assessment` out of a dataset item's expected_output.

    Expected output is usually a dict (or JSON string) that mirrors the verdict
    schema. We accept both shapes; anything else returns None.
    """
    if expected is None:
        return None
    if isinstance(expected, str):
        try:
            expected = json.loads(expected)
        except json.JSONDecodeError:
            return None
    if isinstance(expected, dict):
        val = expected.get("primary_assessment")
        return val if isinstance(val, str) else None
    return None


def _verdict_evaluator(*, output: Any, expected_output: Any = None, **_: Any) -> list[Any]:
    """Emit a `predicted_verdict` (and matching) score per dataset item.

    Each Evaluation Langfuse receives shows up as a sortable column on the
    dataset-run page, which is what makes confusion-matrix assessment usable
    in the UI.
    """
    from langfuse import Evaluation  # local import — Langfuse may be absent in tests

    verdict = parse_verdict_json(output if isinstance(output, str) else None)
    if verdict is None:
        return [
            Evaluation(
                name="predicted_verdict",
                value="unparseable",
                data_type="CATEGORICAL",
                comment="Final message did not contain parseable JSON.",
            )
        ]

    out: list[Any] = []
    predicted = verdict.get("primary_assessment")
    if isinstance(predicted, str):
        out.append(
            Evaluation(
                name="predicted_verdict",
                value=predicted,
                data_type="CATEGORICAL",
            )
        )
    final_decision = verdict.get("final_decision")
    if isinstance(final_decision, str):
        out.append(
            Evaluation(
                name="predicted_final_decision",
                value=final_decision,
                data_type="CATEGORICAL",
            )
        )

    expected = _expected_primary_assessment(expected_output)
    if isinstance(predicted, str) and expected:
        out.append(
            Evaluation(
                name="verdict_match",
                value=1.0 if predicted == expected else 0.0,
                data_type="NUMERIC",
                comment=f"predicted={predicted!r} expected={expected!r}",
            )
        )
    return out


def _run_experiment(dataset: str | None, limit: int | None, item_id: str | None) -> None:
    """Run the orchestrator over a Langfuse dataset and publish a dataset run."""
    lf = get_langfuse()
    if lf is None:
        click.secho(
            "Langfuse not configured: set LANGFUSE_PUBLIC_KEY and LANGFUSE_SECRET_KEY.",
            fg="red",
            err=True,
        )
        sys.exit(1)

    name = dataset or os.environ.get("LANGFUSE_DATASET_NAME", "alert-triage")
    ds = lf.get_dataset(name)
    items = list(ds.items)
    if item_id:
        items = [it for it in items if it.id == item_id]
    if limit is not None:
        items = items[:limit]
    if not items:
        click.secho(
            f"No items in dataset '{name}'"
            + (f" matching item-id {item_id}" if item_id else "")
            + ".",
            fg="red",
            err=True,
        )
        sys.exit(1)

    run_name = f"alert-investigator-{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H-%M-%SZ')}"

    async def task(*, item: Any, **_: Any) -> str:
        prompt = dataset_item_to_prompt(item, name)
        verdict, meta = await _stream_investigation(prompt, item.id)
        # Attach verdict + run metadata to the experiment-item span that
        # run_experiment opened around this task.
        try:
            lf.update_current_span(output=verdict, metadata=meta)
        except Exception as e:  # noqa: BLE001 — never let observability errors mask results
            click.secho(f"  (langfuse: failed to update span: {e})", fg="yellow", err=True)
        return verdict

    result = lf.run_experiment(
        name="alert-investigator",
        run_name=run_name,
        description="Agent-driven investigation of Langfuse dataset items",
        data=items,
        task=task,
        evaluators=[_verdict_evaluator],
        max_concurrency=1,
    )
    lf.flush()

    click.secho(
        f"\nRun '{result.run_name}' linked to dataset '{name}' in Langfuse.",
        fg="green",
        bold=True,
        err=True,
    )
    url = getattr(result, "dataset_run_url", None)
    if url:
        click.secho(f"  → {url}", fg="green", err=True)


@click.command()
@click.option("--dataset", default=None, help="Langfuse dataset name (overrides env).")
@click.option("--limit", type=int, default=None, help="Cap number of alerts to investigate.")
@click.option("--item-id", default=None, help="Investigate one specific dataset item by ID.")
@click.option(
    "--inline",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Read a single alert payload from a local JSON file instead of Langfuse.",
)
def cli(dataset: str | None, limit: int | None, item_id: str | None, inline: Path | None) -> None:
    """Investigate security alerts using the Claude Agent SDK orchestrator."""
    load_dotenv()

    if inline:
        anyio.run(_run_inline, inline.read_text())
        return

    # Langfuse-sourced: use run_experiment so each investigation is traced,
    # linked to its dataset item, and grouped under a named dataset run.
    _run_experiment(dataset, limit, item_id)


if __name__ == "__main__":
    cli()

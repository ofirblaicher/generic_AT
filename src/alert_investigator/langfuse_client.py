"""Pull alert payloads from a Langfuse dataset.

In the existing alert-triage stack, Langfuse already holds the ground-truth
dataset (see triage.prompt's `event_json` input). We treat each dataset item's
`input` field as a raw alert payload and feed it to the orchestrator.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any

import httpx
from langfuse import Langfuse


_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)


def parse_verdict_json(text: str | None) -> dict[str, Any] | None:
    """Extract the verdict JSON from the orchestrator's final message.

    The system prompt asks for a fenced JSON block as the final message, but
    the model isn't always disciplined — accept either a ```json fence or the
    last top-level `{…}` substring. Returns None if nothing parses.
    """
    if not text:
        return None
    candidates: list[str] = []
    for m in _JSON_FENCE_RE.finditer(text):
        candidates.append(m.group(1))
    # Greedy last-`{…}` fallback: find the outermost {...} starting from the
    # first '{' to the matching final '}'. Cheap and good enough since the
    # verdict is the final message.
    first = text.find("{")
    last = text.rfind("}")
    if first != -1 and last != -1 and last > first:
        candidates.append(text[first : last + 1])
    for raw in candidates:
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def _cloudflared_access_token(host: str) -> str | None:
    """Mint a Cloudflare Access JWT for `host` using a local `cloudflared` login.

    Requires the user to have run `cloudflared access login <host>` previously.
    Returns None if cloudflared isn't installed or no token is available — caller
    decides whether to error out.
    """
    if not shutil.which("cloudflared"):
        return None
    try:
        result = subprocess.run(
            ["cloudflared", "access", "token", f"--app={host}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    token = (result.stdout or "").strip()
    # cloudflared prints "Unable to find token for provided application." on stderr/stdout
    # when no session exists. Reject anything that doesn't look like a JWT.
    if token.count(".") != 2 or " " in token:
        return None
    return token


@dataclass
class AlertItem:
    """One alert pulled from a Langfuse dataset run."""

    item_id: str
    dataset_name: str
    payload: dict[str, Any] | str
    expected: Any | None  # ground-truth verdict if present


_CACHED_CLIENT: Langfuse | None = None


def get_langfuse() -> Langfuse | None:
    """Return a cached Langfuse client, or None if credentials aren't set.

    The same instance is reused by both the dataset fetcher and the experiment
    runner, so the Cloudflare Access JWT is attached once and shared.
    """
    global _CACHED_CLIENT
    if _CACHED_CLIENT is not None:
        return _CACHED_CLIENT

    public = os.environ.get("LANGFUSE_PUBLIC_KEY")
    secret = os.environ.get("LANGFUSE_SECRET_KEY")
    host = os.environ.get("LANGFUSE_HOST")
    if not public or not secret:
        return None

    headers: dict[str, str] = {}
    cf_client_id = os.environ.get("CF_ACCESS_CLIENT_ID")
    cf_client_secret = os.environ.get("CF_ACCESS_CLIENT_SECRET")
    cf_jwt = os.environ.get("CF_ACCESS_JWT")
    if cf_client_id and cf_client_secret:
        headers["CF-Access-Client-Id"] = cf_client_id
        headers["CF-Access-Client-Secret"] = cf_client_secret
    elif cf_jwt:
        headers["cf-access-token"] = cf_jwt
    elif host:
        jwt = _cloudflared_access_token(host)
        if jwt:
            headers["cf-access-token"] = jwt

    # `httpx_client` covers the REST API client (used by get_dataset, dataset_run_items, etc).
    # `additional_headers` covers the OTLP span exporter — without it, trace ingestion
    # gets bounced by Cloudflare Access and the dataset-run rows show up without traces.
    httpx_client = httpx.Client(headers=headers) if headers else None
    _CACHED_CLIENT = Langfuse(
        public_key=public,
        secret_key=secret,
        host=host,
        httpx_client=httpx_client,
        additional_headers=headers or None,
    )
    return _CACHED_CLIENT


def _client() -> Langfuse:
    lf = get_langfuse()
    if lf is None:
        raise RuntimeError(
            "Langfuse not configured: set LANGFUSE_PUBLIC_KEY and LANGFUSE_SECRET_KEY "
            "(LANGFUSE_HOST optional, defaults to https://cloud.langfuse.com)."
        )
    return lf


def fetch_alerts(
    dataset_name: str | None = None,
    *,
    limit: int | None = None,
    item_id: str | None = None,
) -> list[AlertItem]:
    """Fetch alert payloads from a Langfuse dataset.

    - `dataset_name` defaults to LANGFUSE_DATASET_NAME env or 'alert-triage'.
    - `item_id` pulls a specific item by ID (useful for re-running one alert).
    - `limit` caps the number of items returned (None = all).
    """
    name = dataset_name or os.environ.get("LANGFUSE_DATASET_NAME", "alert-triage")
    lf = _client()
    dataset = lf.get_dataset(name)
    items = list(dataset.items)
    if item_id:
        items = [it for it in items if it.id == item_id]
    if limit is not None:
        items = items[:limit]

    out: list[AlertItem] = []
    for it in items:
        # Langfuse stores input as dict or string. Normalize to dict when possible.
        raw = it.input
        payload: dict[str, Any] | str
        if isinstance(raw, str):
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                payload = raw
        else:
            payload = raw  # type: ignore[assignment]
        out.append(
            AlertItem(
                item_id=it.id,
                dataset_name=name,
                payload=payload,
                expected=getattr(it, "expected_output", None),
            )
        )
    return out


def alert_as_prompt(item: AlertItem) -> str:
    """Render an AlertItem as the user message for the orchestrator."""
    return _format_prompt(item.item_id, item.dataset_name, item.payload)


def dataset_item_to_prompt(item: Any, dataset_name: str) -> str:
    """Same as `alert_as_prompt`, but accepts a raw Langfuse `DatasetItem`.

    Used by the run_experiment path, where Langfuse hands the task the raw
    dataset item (not our AlertItem wrapper).
    """
    raw = getattr(item, "input", None)
    payload: dict[str, Any] | str
    if isinstance(raw, str):
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = raw
    else:
        payload = raw  # type: ignore[assignment]
    return _format_prompt(getattr(item, "id", "unknown"), dataset_name, payload)


def _format_prompt(item_id: str, dataset_name: str, payload: dict[str, Any] | str | None) -> str:
    if isinstance(payload, dict):
        body = json.dumps(payload, indent=2, default=str)
    else:
        body = str(payload)
    return (
        f"# Alert (Langfuse item {item_id} from dataset '{dataset_name}')\n\n"
        f"```json\n{body}\n```\n\n"
        "Investigate this alert end-to-end following the documented loop. "
        "Print the verdict JSON as your final message."
    )

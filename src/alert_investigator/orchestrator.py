"""Wires the system prompt, in-process MCP tools, and skills into a ClaudeAgentOptions
the SDK can run. One investigation = one call to `investigate_alert`.

Langfuse observability mirrors the alert-triage Go service's pattern:

    trace (created upstream by run_experiment)
    └── agent.alert-investigator         (langfuse.observation.type = "agent")
        └── generation.orchestrator      (langfuse.observation.type = "generation")
            ├── tool.<name>              (one per ToolUseBlock → ToolResultBlock pair)
            └── ...

We never inspect the alert payload — the agent observation's `input` is the
rendered prompt verbatim, so this works for any dataset shape. If Langfuse
isn't configured, the same code path runs without any spans.
"""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ResultMessage,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
    create_sdk_mcp_server,
    query,
)

from .langfuse_client import get_langfuse
from .system_prompt import ORCHESTRATOR_SYSTEM_PROMPT
from .tools import INVESTIGATION_TOOLS

# Resolve the project's .claude/ directory once. We pass cwd to the SDK so it
# picks up our skills/ tree even when the CLI is invoked from elsewhere.
_PACKAGE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _PACKAGE_DIR.parent.parent  # src/alert_investigator → src → project

_TOOL_SERVER_NAME = "investigation_tools"


def _build_options(project_root: Path) -> ClaudeAgentOptions:
    """Construct the agent options. Kept byte-stable so prompt caching can fire."""
    server = create_sdk_mcp_server(
        name=_TOOL_SERVER_NAME,
        version="0.1.0",
        tools=list(INVESTIGATION_TOOLS),
    )

    # MCP tool names are exposed as `mcp__<server>__<tool>`. Pre-approving them
    # means the loop runs autonomously without permission prompts.
    allowed = [
        f"mcp__{_TOOL_SERVER_NAME}__extract_iocs",
        f"mcp__{_TOOL_SERVER_NAME}__extract_entities",
        f"mcp__{_TOOL_SERVER_NAME}__reversinglabs_lookup",
        f"mcp__{_TOOL_SERVER_NAME}__firecrawl_scrape",
        f"mcp__{_TOOL_SERVER_NAME}__firecrawl_search",
    ]

    return ClaudeAgentOptions(
        model=os.environ.get("ALERT_INVESTIGATOR_MODEL", "claude-sonnet-4-6"),
        system_prompt=ORCHESTRATOR_SYSTEM_PROMPT,
        mcp_servers={_TOOL_SERVER_NAME: server},
        allowed_tools=allowed,
        # setting_sources=["project"] tells the SDK to load .claude/ from cwd.
        # skills="all" auto-enables every SKILL.md the SDK discovers there —
        # the Skill tool itself is auto-registered when this is set.
        setting_sources=["project"],
        skills="all",
        cwd=str(project_root),
        permission_mode="bypassPermissions",
        max_turns=int(os.environ.get("ALERT_INVESTIGATOR_MAX_TURNS", "40")),
    )


# --- Langfuse helpers ---------------------------------------------------------


def _normalize_usage(raw: dict[str, Any] | None) -> dict[str, int] | None:
    """Map agent-SDK usage keys → Langfuse `usage_details` shape.

    The SDK reports keys like `input_tokens` / `output_tokens` /
    `cache_creation_input_tokens` / `cache_read_input_tokens`. Langfuse expects
    a flat dict of ints; the special key `total` is auto-summed by Langfuse if
    omitted but we set it explicitly so the trace shows it without ambiguity.
    """
    if not raw:
        return None
    out: dict[str, int] = {}
    mapping = {
        "input_tokens": "input",
        "output_tokens": "output",
        "cache_creation_input_tokens": "cache_creation_input",
        "cache_read_input_tokens": "cache_read_input",
    }
    for src, dst in mapping.items():
        v = raw.get(src)
        if isinstance(v, int):
            out[dst] = v
    if not out:
        return None
    out["total"] = out.get("input", 0) + out.get("output", 0)
    return out


def _parse_verdict(text: str | None) -> Any:
    """Try to parse the orchestrator's final text as JSON. Falls back to raw."""
    if not text:
        return None
    stripped = text.strip()
    # Strip ```json ... ``` fences if the model wrapped its verdict.
    if stripped.startswith("```"):
        stripped = stripped.strip("`")
        if stripped.lower().startswith("json"):
            stripped = stripped[4:].lstrip()
    try:
        return json.loads(stripped)
    except (json.JSONDecodeError, TypeError):
        return text


# --- Public API ---------------------------------------------------------------


async def investigate_alert(
    prompt: str,
    *,
    project_root: Path | None = None,
) -> AsyncIterator[dict[str, Any]]:
    """Run one investigation. Yields lightweight event dicts so callers can
    stream progress to a UI/log without coupling to the SDK message types.

    When Langfuse is configured, nests three levels of observations under
    whatever span is currently active (typically the `run_experiment` item
    span). Otherwise runs without any tracing overhead.
    """
    options = _build_options(project_root or _PROJECT_ROOT)
    lf = get_langfuse()

    # Use ExitStack so we can branch on whether Langfuse is configured without
    # duplicating the entire loop body.
    with ExitStack() as stack:
        agent_obs = None
        gen_obs = None
        if lf is not None:
            agent_obs = stack.enter_context(
                lf.start_as_current_observation(
                    name="alert-investigator",
                    as_type="agent",
                    input=prompt,
                    metadata={
                        "backend": "claude-agent-sdk",
                        "model": options.model,
                        "max_turns": options.max_turns,
                        "skills": "all",
                    },
                )
            )
            gen_obs = stack.enter_context(
                lf.start_as_current_observation(
                    name="orchestrator",
                    as_type="generation",
                    model=options.model,
                    input=prompt,
                )
            )

        # Live state during the loop ------------------------------------------
        tool_obs_by_id: dict[str, Any] = {}
        verdict_text: str | None = None
        usage_raw: dict[str, Any] | None = None
        total_cost_usd: float | None = None
        num_turns: int | None = None
        duration_ms: int | None = None
        stop_reason: str | None = None

        async for msg in query(prompt=prompt, options=options):
            if isinstance(msg, AssistantMessage):
                for block in msg.content:
                    if isinstance(block, TextBlock):
                        yield {"type": "text", "text": block.text}
                        # Last text block before ResultMessage is the verdict.
                        verdict_text = block.text
                    elif isinstance(block, ToolUseBlock):
                        yield {
                            "type": "tool_use",
                            "tool": block.name,
                            "input": block.input,
                        }
                        if lf is not None:
                            # Strip the `mcp__investigation_tools__` prefix for
                            # a cleaner span name; full name lives in metadata.
                            short = block.name.rsplit("__", 1)[-1]
                            tool_obs_by_id[block.id] = lf.start_observation(
                                name=short,
                                as_type="tool",
                                input=block.input,
                                metadata={"full_name": block.name, "tool_use_id": block.id},
                            )

            elif isinstance(msg, UserMessage):
                # The agent SDK feeds tool results back as ToolResultBlocks in
                # a UserMessage. Close the matching tool observation.
                content = msg.content if isinstance(msg.content, list) else []
                for block in content:
                    if isinstance(block, ToolResultBlock):
                        obs = tool_obs_by_id.pop(block.tool_use_id, None)
                        if obs is not None:
                            is_error = bool(getattr(block, "is_error", False))
                            obs.update(
                                output=block.content,
                                level="ERROR" if is_error else None,
                            )
                            obs.end()

            elif isinstance(msg, ResultMessage):
                verdict_text = getattr(msg, "result", None) or verdict_text
                usage_raw = getattr(msg, "usage", None)
                total_cost_usd = getattr(msg, "total_cost_usd", None)
                num_turns = getattr(msg, "num_turns", None)
                duration_ms = getattr(msg, "duration_ms", None)
                stop_reason = getattr(msg, "stop_reason", None)
                yield {
                    "type": "result",
                    "result": verdict_text,
                    "duration_ms": duration_ms,
                    "total_cost_usd": total_cost_usd,
                    "num_turns": num_turns,
                }

        # Loop done — finalize Langfuse observations --------------------------
        if lf is None:
            return

        # Any tool spans that never received a result are anomalous; flag them.
        for orphan in tool_obs_by_id.values():
            orphan.update(
                level="WARNING",
                output={"note": "no ToolResultBlock observed before end-of-stream"},
            )
            orphan.end()

        verdict_obj = _parse_verdict(verdict_text)
        usage_details = _normalize_usage(usage_raw)
        cost_details = {"total": total_cost_usd} if total_cost_usd is not None else None
        run_meta = {
            "backend": "claude-agent-sdk",
            "model": options.model,
            "num_turns": num_turns,
            "duration_ms": duration_ms,
            "stop_reason": stop_reason,
            "total_cost_usd": total_cost_usd,
        }
        # Drop None values so the metadata pane in Langfuse stays tidy.
        run_meta = {k: v for k, v in run_meta.items() if v is not None}

        if gen_obs is not None:
            gen_obs.update(
                output=verdict_obj,
                usage_details=usage_details,
                cost_details=cost_details,
                metadata=run_meta,
            )
        if agent_obs is not None:
            agent_obs.update(output=verdict_obj, metadata=run_meta)

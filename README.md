# Alert Investigator (POC)

Agent-driven investigation layer on top of the production [`alert-triage`](../../../GitHub/alert-triage) service. Same input (Langfuse dataset), same verdict schema — but the single `triage.prompt` call is replaced with an orchestrator agent (Claude Agent SDK) that runs an investigation loop with tools + lane-specific skills.

## Why not just extend the current AT?

Today's AT is **one LLM call → verdict**. The things this POC explores aren't expressible inside that shape:

- **Investigation loop** — extract IOC → enrich → re-think → enrich more. A single prompt can't iterate on its own findings.
- **Runtime lane selection** — pick endpoint / identity / phishing / cloud playbook *after* seeing the alert, and actually load that playbook's instructions. Today the lane logic is inlined into one prompt.
- **Enrichment beyond GTI** — ReversingLabs lookups, live URL scrape, web search fallback. Current pipeline bakes in GTI only.
- **Investigative gaps as a first-class output** — when a tool isn't configured / fails, the agent records the gap instead of fabricating a verdict.

## Open questions to settle before this becomes a real thing

1. **Why not HyperAgent?** Can the same orchestration loop run on HyperAgent rather than the Agent SDK? What's lost/gained?
2. **Which alert types is this actually for?** The 4 lanes (endpoint / identity / phishing / cloud) are the existing taxonomy. Is there a concrete *new* alert type that today's AT fails on? Need a real example payload per new type before we commit.
3. **Does the verdict schema still fit?** It matches `triage.prompt` 1:1 today so the same eval scorer works. Some fields (formula/prompt-rule hits, GTI-specific keys) won't have a meaningful value in the agent flow. Which stay, which drop, which need to be added (e.g. `investigative_gaps`, tool-call trace)?

## Architecture

```
   Langfuse dataset                    ┌──────────────────────────────────────┐
   ┌───────────────┐    one item       │           orchestrator               │
   │ alert payload │ ────────────────▶ │  Claude Agent SDK (Sonnet 4.6)       │
   └───────────────┘                   │                                      │
                                       │  in-process MCP server:              │
                                       │    extract_iocs                      │
                                       │    reversinglabs_lookup              │
                                       │    firecrawl_scrape                  │
                                       │    firecrawl_search                  │
                                       │                                      │
                                       │  auto-loaded skills from             │
                                       │  .claude/skills/:                    │
                                       │    endpoint-investigation            │
                                       │    identity-investigation            │
                                       │    phishing-investigation            │
                                       │    cloud-investigation               │
                                       └──────────────────────────────────────┘
                                                       │
                                              verdict JSON (same schema
                                              as the existing triage.prompt
                                              output_format)
```

Loop: normalize → extract → enrich → lane-classify → invoke skill → hypothesis → verdict. Verdict JSON keys match `triage.prompt` so the existing eval scorer grades both paths.

## Layout

```
generic at/
├── pyproject.toml
├── .env.example
├── .claude/skills/
│   ├── endpoint-investigation/SKILL.md
│   ├── identity-investigation/SKILL.md
│   ├── phishing-investigation/SKILL.md
│   └── cloud-investigation/SKILL.md
├── src/alert_investigator/
│   ├── main.py              # CLI entry
│   ├── orchestrator.py      # ClaudeAgentOptions + MCP server wiring
│   ├── system_prompt.py     # frozen system prompt (cache-stable)
│   ├── langfuse_client.py   # pulls dataset items
│   └── tools/
│       ├── ioc_extraction.py
│       ├── reversinglabs.py
│       └── firecrawl_tool.py
└── tests/
    └── test_ioc_extraction.py
```

## Setup

```sh
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
# Fill in ANTHROPIC_API_KEY, LANGFUSE_*, REVERSINGLABS_*, FIRECRAWL_API_KEY
```

If `REVERSINGLABS_*` or `FIRECRAWL_API_KEY` is missing, the matching tool returns a "not configured" error and the agent records an `investigative_gap` rather than fabricating a verdict.

## Run

```sh
# Pull every item from the dataset named in LANGFUSE_DATASET_NAME and investigate each:
alert-investigator

# Just one item from the dataset:
alert-investigator --limit 1

# Re-run a specific item by ID:
alert-investigator --item-id abc123

# Skip Langfuse entirely and feed a raw JSON file:
alert-investigator --inline path/to/alert.json
```

The agent's text and tool calls stream to stdout; the final assistant message is the verdict JSON.

## How it maps to `alert-triage`

|                          | `alert-triage` (prod)                | This POC                                       |
| ------------------------ | ------------------------------------ | ---------------------------------------------- |
| Verdict generation       | One LLM call (`triage.prompt`)       | Agent loop with tools + skills                 |
| Enrichment               | GTI, baked into pipeline             | RL + Firecrawl, called by the agent on demand  |
| Lane handling            | Inlined in the prompt                | Loads a lane-specific `SKILL.md` at runtime    |
| Web fallback             | None                                 | Firecrawl scrape/search                        |
| Output schema            | `triage.prompt` `output_format`      | Same (see `system_prompt.py`)                  |

## Tests

```sh
pytest
```

Covers the IOC extractor only — the rest is thin tool wrappers where mocks would test the mocks.

## What's deliberately not in this POC

- **No retry / backoff** on RL or Firecrawl. They surface errors; the orchestrator decides how to proceed.
- **No persistence** of investigation results back to Langfuse. Easy follow-up — `langfuse.create_dataset_run_item(...)` after the verdict.
- **No formula/prompt-rule layer** from the production pipeline. The skills are the closest equivalent, and they're additive.
- **No human-in-the-loop**. `permission_mode="bypassPermissions"` runs end-to-end. For a UI integration, drop that and wire up `can_use_tool`.

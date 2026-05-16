"""Firecrawl tools — web research fallback when the orchestrator is unsure.

Two tools:
  - firecrawl_scrape: pull readable markdown from a single URL.
  - firecrawl_search: search the web and return the top results with snippets.

Live calls go out only when FIRECRAWL_API_KEY is set. The firecrawl-py SDK is
the official client; we use its async surface so we don't block the agent loop.
"""

from __future__ import annotations

import json
import os
from typing import Any

from claude_agent_sdk import tool

_NOT_CONFIGURED_MSG = (
    "Firecrawl not configured: set FIRECRAWL_API_KEY. The orchestrator should "
    "proceed using available enrichment and record this as an investigative gap."
)


def _api_key() -> str | None:
    return os.environ.get("FIRECRAWL_API_KEY")


def _client():
    # Import lazily so the package is optional at install time.
    from firecrawl import AsyncFirecrawl  # type: ignore[import-not-found]

    return AsyncFirecrawl(api_key=_api_key())


@tool(
    "firecrawl_scrape",
    "Scrape a single URL and return its main content as markdown. Use when a "
    "specific page (vendor advisory, threat-intel blog, vendor portal) is known "
    "to contain information about an IOC, CVE, malware family, or TTP. Returns "
    "the page title and clean markdown body.",
    {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Absolute URL to scrape."},
            "only_main_content": {
                "type": "boolean",
                "description": "Strip navigation, ads, and chrome. Defaults to true.",
            },
        },
        "required": ["url"],
    },
)
async def firecrawl_scrape(args: dict[str, Any]) -> dict[str, Any]:
    if not _api_key():
        return {"content": [{"type": "text", "text": _NOT_CONFIGURED_MSG}], "is_error": True}

    url = args.get("url")
    if not isinstance(url, str) or not url.strip():
        return {
            "content": [{"type": "text", "text": "Error: 'url' must be a non-empty string."}],
            "is_error": True,
        }
    only_main = bool(args.get("only_main_content", True))

    try:
        fc = _client()
        doc = await fc.scrape(
            url=url,
            formats=["markdown"],
            only_main_content=only_main,
        )
    except Exception as e:  # firecrawl-py raises its own exception types
        return {
            "content": [{"type": "text", "text": f"Firecrawl scrape failed for {url!r}: {e}"}],
            "is_error": True,
        }

    # firecrawl-py returns a Document-like object with .markdown and .metadata.
    markdown = getattr(doc, "markdown", None) or getattr(doc, "content", None) or ""
    metadata = getattr(doc, "metadata", {}) or {}
    title = (metadata or {}).get("title")
    out = {
        "url": url,
        "title": title,
        "markdown": markdown[:50_000],  # belt-and-braces: cap so a giant page doesn't blow context
    }
    return {"content": [{"type": "text", "text": json.dumps(out, indent=2, default=str)}]}


@tool(
    "firecrawl_search",
    "Search the web and return the top results. Use when you need to identify "
    "an unknown IOC, malware family, threat actor, or technique. Returns title, "
    "URL, and a snippet for each result. Follow up with firecrawl_scrape on the "
    "most promising URL.",
    {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "Search query."},
            "limit": {
                "type": "integer",
                "description": "Max results to return (default 5, capped at 10).",
            },
        },
        "required": ["query"],
    },
)
async def firecrawl_search(args: dict[str, Any]) -> dict[str, Any]:
    if not _api_key():
        return {"content": [{"type": "text", "text": _NOT_CONFIGURED_MSG}], "is_error": True}

    query = args.get("query")
    if not isinstance(query, str) or not query.strip():
        return {
            "content": [{"type": "text", "text": "Error: 'query' must be a non-empty string."}],
            "is_error": True,
        }
    limit = min(int(args.get("limit") or 5), 10)

    try:
        fc = _client()
        res = await fc.search(query=query, limit=limit)
    except Exception as e:
        return {
            "content": [{"type": "text", "text": f"Firecrawl search failed for {query!r}: {e}"}],
            "is_error": True,
        }

    # firecrawl-py returns a SearchResult-like object with .web list of items.
    items = getattr(res, "web", None) or getattr(res, "data", None) or []
    summary = [
        {
            "title": getattr(it, "title", None) or it.get("title") if isinstance(it, dict) else None,
            "url": getattr(it, "url", None) or (it.get("url") if isinstance(it, dict) else None),
            "snippet": (
                getattr(it, "description", None)
                or getattr(it, "snippet", None)
                or (it.get("description") if isinstance(it, dict) else None)
            ),
        }
        for it in items
    ]
    return {"content": [{"type": "text", "text": json.dumps({"query": query, "results": summary}, indent=2)}]}

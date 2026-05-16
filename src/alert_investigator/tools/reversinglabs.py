"""ReversingLabs TitaniumCloud enrichment tool.

Wraps the TitaniumCloud REST endpoints:
  - File reputation (Malware Presence) for hashes
  - URL / Domain / IP reputation (Network Reputation APIs)

Auth: HTTP Basic, credentials in REVERSINGLABS_USERNAME / REVERSINGLABS_PASSWORD.
Returns the relevant slice of the response as JSON text. On missing creds the tool
returns an explicit error block so the model marks enrichment as an investigative
gap instead of fabricating verdicts.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

import httpx
from claude_agent_sdk import tool

_DEFAULT_HOST = "https://data.reversinglabs.com"
_TIMEOUT = httpx.Timeout(20.0, connect=5.0)

_HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256"}


def _creds() -> tuple[str, str] | None:
    user = os.environ.get("REVERSINGLABS_USERNAME")
    pw = os.environ.get("REVERSINGLABS_PASSWORD")
    if not user or not pw:
        return None
    return (user, pw)


def _host() -> str:
    return os.environ.get("REVERSINGLABS_HOST", _DEFAULT_HOST).rstrip("/")


def _hash_type(value: str) -> str | None:
    v = value.strip().lower()
    if not re.fullmatch(r"[a-f0-9]+", v):
        return None
    return _HASH_KIND.get(len(v))


async def _lookup_hash(value: str, auth: tuple[str, str]) -> dict[str, Any]:
    htype = _hash_type(value)
    if htype is None:
        return {"error": f"Not a valid MD5/SHA1/SHA256 hash: {value!r}"}
    url = f"{_host()}/api/databrowser/malware_presence/query/{htype}/{value.lower()}?format=json"
    async with httpx.AsyncClient(timeout=_TIMEOUT, auth=auth) as client:
        r = await client.get(url)
    if r.status_code == 404:
        return {"kind": "hash", "value": value, "verdict": "unknown", "raw": "not found in TitaniumCloud"}
    r.raise_for_status()
    body = r.json()
    mp = body.get("rl", {}).get("malware_presence", {})
    return {
        "kind": "hash",
        "value": value,
        "hash_type": htype,
        "status": mp.get("status"),                      # MALICIOUS / SUSPICIOUS / KNOWN / UNKNOWN
        "threat_name": mp.get("threat_name"),
        "threat_level": mp.get("threat_level"),
        "trust_factor": mp.get("trust_factor"),
        "classification": mp.get("classification"),
        "reason": mp.get("reason"),
        "first_seen": mp.get("first_seen"),
        "last_seen": mp.get("last_seen"),
        "scanner_count": mp.get("scanner_count"),
        "scanner_match": mp.get("scanner_match"),
    }


async def _lookup_network(kind: str, value: str, auth: tuple[str, str]) -> dict[str, Any]:
    """URL / domain / IP reputation via the Network Reputation APIs."""
    if kind == "url":
        path = "/api/networking/url/v1/report/query/json"
        body = {"rl": {"query": {"url": value, "response_format": "json"}}}
    elif kind == "domain":
        path = "/api/networking/domain/report/v1/query/json"
        body = {"rl": {"query": {"domain": value, "response_format": "json"}}}
    elif kind == "ip":
        path = "/api/networking/ip/reputation/v1/query/json"
        body = {"rl": {"query": {"ip": value, "response_format": "json"}}}
    else:
        return {"error": f"unknown kind: {kind!r}"}

    async with httpx.AsyncClient(timeout=_TIMEOUT, auth=auth) as client:
        r = await client.post(f"{_host()}{path}", json=body)
    if r.status_code == 404:
        return {"kind": kind, "value": value, "verdict": "unknown", "raw": "not found"}
    r.raise_for_status()
    payload = r.json().get("rl", {})

    # Endpoints disagree on field names; surface the common ones.
    report = (
        payload.get("url_report")
        or payload.get("domain_report")
        or payload.get("ip_report")
        or payload
    )
    return {
        "kind": kind,
        "value": value,
        "classification": report.get("classification") or report.get("third_party_reputations"),
        "reputation": report.get("reputation"),
        "first_seen": report.get("first_seen"),
        "last_seen": report.get("last_seen"),
        "raw": report,
    }


@tool(
    "reversinglabs_lookup",
    "Enrich an IOC via ReversingLabs TitaniumCloud. "
    "For 'hash' (MD5/SHA1/SHA256) it queries Malware Presence; "
    "for 'url'/'domain'/'ip' it queries the Network Reputation APIs. "
    "Returns classification, threat name, reputation, and first/last seen. "
    "Requires REVERSINGLABS_USERNAME and REVERSINGLABS_PASSWORD env vars; "
    "if absent the call returns an error so missing enrichment is recorded as an investigative gap.",
    {
        "type": "object",
        "properties": {
            "kind": {
                "type": "string",
                "enum": ["hash", "url", "domain", "ip"],
                "description": "Type of IOC to enrich.",
            },
            "value": {
                "type": "string",
                "description": "The IOC value. For URLs include the scheme.",
            },
        },
        "required": ["kind", "value"],
    },
)
async def reversinglabs_lookup(args: dict[str, Any]) -> dict[str, Any]:
    kind = args.get("kind")
    value = args.get("value")
    if not isinstance(kind, str) or not isinstance(value, str) or not value.strip():
        return {
            "content": [{"type": "text", "text": "Error: 'kind' and 'value' must be non-empty strings."}],
            "is_error": True,
        }

    auth = _creds()
    if auth is None:
        return {
            "content": [{
                "type": "text",
                "text": "ReversingLabs not configured: set REVERSINGLABS_USERNAME and "
                        "REVERSINGLABS_PASSWORD. Record this as an investigative gap.",
            }],
            "is_error": True,
        }

    try:
        if kind == "hash":
            result = await _lookup_hash(value.strip(), auth)
        else:
            result = await _lookup_network(kind, value.strip(), auth)
    except httpx.HTTPStatusError as e:
        return {
            "content": [{
                "type": "text",
                "text": f"ReversingLabs HTTP {e.response.status_code} for {kind}={value!r}: "
                        f"{e.response.text[:500]}",
            }],
            "is_error": True,
        }
    except httpx.HTTPError as e:
        return {
            "content": [{
                "type": "text",
                "text": f"ReversingLabs network error for {kind}={value!r}: {e}",
            }],
            "is_error": True,
        }

    return {"content": [{"type": "text", "text": json.dumps(result, indent=2, default=str)}]}

"""IOC extraction tool — pulls IPs, URLs, domains, hashes, and user-agents out of
arbitrary alert text. Pure regex + light filtering; no network."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

from claude_agent_sdk import tool

# --- Regex bank ----------------------------------------------------------------

# IPv4 octet 0-255. Strict so we don't pick up version strings like "1.2.3.4.5".
_IPV4 = re.compile(
    r"(?<![\w.])"
    r"((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\."
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\."
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\."
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))"
    r"(?![\w.])"
)

# IPv6 — permissive, good enough for IOC pickup.
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")

# URL — http(s)://... or hxxp(s)://... (defanged).
_URL = re.compile(
    r"\b(?:h(?:tt|xx)ps?)://[^\s\"'<>(){}\[\]\\,]+",
    re.IGNORECASE,
)

# Domain — labels separated by . with a TLD of length 2+.
_DOMAIN = re.compile(
    r"(?<![\w.@])"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}"
    r"(?![\w.])"
)

# File hashes — exact lengths for MD5/SHA1/SHA256/SHA512.
_HASH_PATTERNS = {
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha512": re.compile(r"\b[a-fA-F0-9]{128}\b"),
}

# User-agent — anchored on a "User-Agent: ..." header or a typical UA prefix.
_USER_AGENT = re.compile(
    r"(?:User-Agent\s*[:=]\s*|\")"
    r"(Mozilla/[^\r\n\"]+|curl/[^\s\"]+|python-requests/[^\s\"]+|"
    r"PostmanRuntime/[^\s\"]+|Wget/[^\s\"]+|Go-http-client/[^\s\"]+)",
    re.IGNORECASE,
)

# Common file extensions that look like domains but aren't.
_NON_DOMAIN_TLDS = {
    "exe", "dll", "sys", "bat", "ps1", "vbs", "js", "py", "sh",
    "log", "txt", "json", "yaml", "yml", "xml", "csv", "md",
    "png", "jpg", "jpeg", "gif", "pdf", "zip", "tar", "gz",
}

# --- Noise filters ------------------------------------------------------------
#
# Two precision problems we filter out:
#
#   1. Alert-source metadata fields whose VALUES look IOC-shaped but aren't
#      observables — e.g. `detection_id`, `composite_id`, `event_reference_url`.
#      A 32-char hex detection ID matches MD5; a console URL matches URL.
#      Filter applied via `_in_metadata_value(text, position)` which checks
#      whether the match position is inside one of these fields' values.
#
#   2. Vendor console domains (Falcon, Sentinel One, Defender, Wiz, Okta…).
#      They appear in every alert from the corresponding product as part of
#      reference URLs / source metadata, never as a real observable.

_METADATA_FIELD_NAMES = (
    # Generic IDs that look like hashes/UUIDs
    "detection_id", "detectionid",
    "composite_id", "compositeid",
    "event_id", "eventid",
    "alert_id", "alertid",
    "incident_id", "incidentid",
    "case_id", "caseid",
    "ticket_id", "ticketid",
    "correlation_id", "correlationid",
    "request_id", "requestid",
    "trace_id", "traceid",
    "span_id", "spanid",
    "parent_id", "parentid",
    "pattern_id", "patternid",
    "rule_id", "ruleid",
    "customer_id", "customerid",
    "tenant_id", "tenantid",
    "agent_id", "agentid",
    "quarantined_file_id",
    # Reference URLs that point back to the alerting product's console
    "event_reference_url",
    "reference_url", "referenceurl",
    "console_url", "consoleurl",
    "alert_url", "alerturl",
    "detection_url", "detectionurl",
    "deeplink", "permalink",
)

# Matches `"<metadata_name>"\s*[:=]\s*"?` (JSON / YAML / `key=value`). The
# IGNORECASE flag lets us avoid duplicating capitalized variants.
_METADATA_PREFIX = re.compile(
    r'["\']?(?:' + "|".join(re.escape(n) for n in _METADATA_FIELD_NAMES) + r')["\']?\s*[:=]\s*["\']?',
    re.IGNORECASE,
)

_METADATA_WINDOW = 80  # max chars before a match we'll scan for a field prefix
_VALUE_TERMINATORS = re.compile(r"[,}\]\n]")


def _in_metadata_value(text: str, position: int) -> bool:
    """True when `position` falls inside the value of a metadata-named field.

    Strategy: find the closest metadata field prefix ending within
    `_METADATA_WINDOW` chars before `position`, then check there's no value
    terminator (`,` / `}` / `]` / newline) between the prefix and the match —
    those would signal we've moved on to a different field.
    """
    start = max(0, position - _METADATA_WINDOW)
    last_end: int | None = None
    for m in _METADATA_PREFIX.finditer(text, start, position):
        last_end = m.end()
    if last_end is None:
        return False
    return _VALUE_TERMINATORS.search(text, last_end, position) is None


# Vendor consoles. Matched as exact host OR any subdomain (suffix `.<host>`).
_VENDOR_CONSOLE_HOSTS = frozenset({
    # CrowdStrike
    "falcon.crowdstrike.com", "crowdstrike.com",
    # SentinelOne
    "sentinelone.net",
    # Microsoft Defender / Entra / Sentinel
    "security.microsoft.com", "securitycenter.microsoft.com",
    "portal.azure.com", "entra.microsoft.com", "sentinel.azure.com",
    # AWS
    "console.aws.amazon.com", "signin.aws.amazon.com",
    # GCP / Chronicle
    "console.cloud.google.com", "chronicle.security", "chronicle.googleapis.com",
    # Wiz
    "app.wiz.io",
    # Okta (covers any `<tenant>.okta.com` via suffix)
    "okta.com",
    # Splunk
    "splunkcloud.com", "splunk.com",
    # Proofpoint / Mimecast / Abnormal admin consoles
    "proofpoint.com", "mimecast.com", "abnormalsecurity.com",
    # Google Workspace
    "admin.google.com",
})


def _is_vendor_console(host: str) -> bool:
    h = host.lower().rstrip(".")
    if h in _VENDOR_CONSOLE_HOSTS:
        return True
    return any(h.endswith("." + vh) for vh in _VENDOR_CONSOLE_HOSTS)


def _defang(s: str) -> str:
    """Refang defanged indicators so output uses canonical forms."""
    return (
        s.replace("hxxp", "http")
        .replace("HXXP", "HTTP")
        .replace("[.]", ".")
        .replace("(.)", ".")
    )


def _is_routable_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
    )


def _looks_like_filename(domain: str) -> bool:
    tld = domain.rsplit(".", 1)[-1].lower()
    return tld in _NON_DOMAIN_TLDS


def _extract(text: str) -> dict[str, list[str]]:
    refanged = _defang(text)

    ips: set[str] = set()
    for m in _IPV4.finditer(refanged):
        if _in_metadata_value(refanged, m.start()):
            continue
        if _is_routable_ip(m.group(1)):
            ips.add(m.group(1))
    for m in _IPV6.finditer(refanged):
        if _in_metadata_value(refanged, m.start()):
            continue
        if _is_routable_ip(m.group(0)):
            ips.add(m.group(0))

    urls: set[str] = set()
    url_hosts: set[str] = set()
    for m in _URL.finditer(refanged):
        if _in_metadata_value(refanged, m.start()):
            continue
        url = m.group(0).rstrip(".,;)")
        host: str | None = None
        try:
            host = urlparse(url).hostname
        except ValueError:
            host = None
        if host and _is_vendor_console(host):
            continue  # vendor-console reference URL — not an observable
        urls.add(url)
        if host:
            url_hosts.add(host.lower())

    domains: set[str] = set()
    for m in _DOMAIN.finditer(refanged):
        if _in_metadata_value(refanged, m.start()):
            continue
        d = m.group(0).lower().rstrip(".")
        if _looks_like_filename(d):
            continue
        if _is_vendor_console(d):
            continue
        domains.add(d)
    # url_hosts already filtered above; union them in (dedup is set-native).
    domains.update(url_hosts)

    hashes: dict[str, list[str]] = {}
    seen_hashes: set[str] = set()
    # Process longest-first so a SHA256 doesn't also get picked up as MD5+SHA1.
    for kind in ("sha512", "sha256", "sha1", "md5"):
        matches = []
        for m in _HASH_PATTERNS[kind].finditer(refanged):
            if _in_metadata_value(refanged, m.start()):
                continue
            h = m.group(0).lower()
            if h in seen_hashes:
                continue
            seen_hashes.add(h)
            matches.append(h)
        if matches:
            hashes[kind] = matches

    user_agents = sorted({m.group(1) for m in _USER_AGENT.finditer(refanged)})

    return {
        "ips": sorted(ips),
        "urls": sorted(urls),
        "domains": sorted(domains),
        "hashes": hashes,  # type: ignore[dict-item]
        "user_agents": user_agents,
    }


@tool(
    "extract_iocs",
    "Extract observable IOCs (public IPs, URLs, domains, file hashes, user-agents) "
    "from a raw alert payload. Defangs hxxp:// and [.] forms. Filters private/reserved "
    "IPs and obvious filenames. Returns structured JSON for downstream enrichment.",
    {"text": str},
)
async def extract_iocs(args: dict[str, Any]) -> dict[str, Any]:
    text = args.get("text", "")
    if not isinstance(text, str):
        return {
            "content": [{"type": "text", "text": "Error: 'text' must be a string."}],
            "is_error": True,
        }
    if not text.strip():
        return {
            "content": [{"type": "text", "text": json.dumps({"ips": [], "urls": [], "domains": [], "hashes": {}, "user_agents": []})}],
        }

    result = _extract(text)
    return {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]}

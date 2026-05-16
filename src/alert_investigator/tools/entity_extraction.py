"""Entity extraction — pulls *investigation entities* out of an alert payload.

This is the counterpart to `extract_iocs`. The split is conceptual:

  - `extract_iocs`     → enrichable IOCs (IPs, URLs, domains, hashes, UAs).
                         Things you'd send to ReversingLabs / VirusTotal /
                         Firecrawl. Pure regex over free text.

  - `extract_entities` → investigation entities (identity, host, process/file,
                         cloud principal, data, email). Things that shape the
                         narrative but are never "enriched" via threat intel.
                         Field-walk over structured alerts; regex fallback for
                         free-text leaves.

The tool walks known schema field paths (ECS, OCSF, Okta, Defender,
CrowdStrike, CloudTrail, GuardDuty, Defender for O365). Match is dotted-path
first (specific) then leaf-key (broad-but-unambiguous), both case-insensitive.
"""

from __future__ import annotations

import json
import re
from typing import Any

from claude_agent_sdk import tool

# --- Field maps ---------------------------------------------------------------

# Dotted-path → (section, canonical_name). Most specific. Lower-cased lookup.
# Cover the schemas the agent is most likely to see: ECS, OCSF, vendor-native
# (Okta, Defender for Endpoint, CrowdStrike, AWS CloudTrail / GuardDuty,
# Defender for O365).
_DOTTED_PATH_MAP: dict[str, tuple[str, str]] = {
    # --- identity (ECS / OCSF + nested user-object variants) ------------------
    # Lookup walks suffixes too, so any `<noun>.user.name` matches via `user.name`.
    "user.name": ("identity", "username"),
    "user.email": ("identity", "email"),
    "user.id": ("identity", "user_id"),
    "user.domain": ("identity", "domain"),
    "user.full_name": ("identity", "full_name"),
    "user.roles": ("identity", "role"),
    "user.group.name": ("identity", "group"),
    "user.userid": ("identity", "username"),                  # Chronicle UDM
    "user.email_addresses": ("identity", "email"),            # Chronicle UDM
    "user.user_display_name": ("identity", "full_name"),      # Chronicle UDM
    "user.userprincipalname": ("identity", "upn"),            # Entra audit
    "actor.user.name": ("identity", "username"),
    "actor.user.email_addr": ("identity", "email"),
    "actor.user.uid": ("identity", "user_id"),
    # Okta system log
    "actor.alternateid": ("identity", "upn"),
    "actor.displayname": ("identity", "full_name"),
    "actor.id": ("identity", "user_id"),
    "actor.type": ("identity", "user_type"),
    "actor.email": ("identity", "email"),                     # Google Workspace
    "actor.profileid": ("identity", "user_id"),               # Google Workspace
    "target.alternateid": ("identity", "upn"),
    "target.displayname": ("identity", "full_name"),
    # Entra ID sign-in / audit
    "userdetails.userprincipalname": ("identity", "upn"),
    "userdetails.displayname": ("identity", "full_name"),
    "initiatedby.user.id": ("identity", "user_id"),
    "initiatedby.user.userprincipalname": ("identity", "upn"),
    "initiatedby.user.displayname": ("identity", "full_name"),
    "targetresources.userprincipalname": ("identity", "upn"),
    # Microsoft Sentinel Entity schema
    "account.accountname": ("identity", "username"),
    "account.upnsuffix": ("identity", "domain"),
    "account.sid": ("identity", "sid"),
    "account.aaduserid": ("identity", "user_id"),
    "account.objectguid": ("identity", "user_id"),
    # Defender for Cloud / Azure SC nested entities
    "entities.account.userprincipalname": ("identity", "upn"),
    # --- host (ECS / OCSF + Sentinel + Chronicle + S1 + Entra) ----------------
    "host.name": ("host", "hostname"),
    "host.hostname": ("host", "hostname"),
    "host.os.name": ("host", "os"),
    "host.os.full": ("host", "os"),
    "host.id": ("host", "host_id"),
    "device.hostname": ("host", "hostname"),
    "device.name": ("host", "hostname"),
    "device.os.name": ("host", "os"),
    "asset.hostname": ("host", "hostname"),                   # Chronicle UDM
    "asset.asset_id": ("host", "host_id"),                    # Chronicle UDM
    "devicedetail.displayname": ("host", "hostname"),         # Entra
    "devicedetail.operatingsystem": ("host", "os"),
    "devicedetail.deviceid": ("host", "host_id"),
    "agentdetectioninfo.agentcomputername": ("host", "hostname"),  # SentinelOne
    "agentdetectioninfo.agentosname": ("host", "os"),
    "agentdetectioninfo.agentdomain": ("identity", "domain"),
    "srcprocuser.name": ("identity", "username"),             # SentinelOne DV concat segment
    "tgtprocuser.name": ("identity", "username"),
    "srcprocuser.uid": ("identity", "user_id"),
    "tgtprocuser.uid": ("identity", "user_id"),
    "entities.host.hostname": ("host", "hostname"),           # Azure SC
    # --- process / file (ECS / OCSF + S1 + Sentinel + Chronicle + Defender) --
    "process.name": ("process_file", "process"),
    "process.executable": ("process_file", "process_path"),
    "process.command_line": ("process_file", "command_line"),
    "process.cmd_line": ("process_file", "command_line"),
    "process.parent.name": ("process_file", "parent_process"),
    "process.parent.executable": ("process_file", "parent_process_path"),
    "process.parent.command_line": ("process_file", "parent_command_line"),
    "process.pid": ("process_file", "pid"),
    "process.file.full_path": ("process_file", "process_path"),  # Chronicle UDM
    "file.path": ("process_file", "file_path"),
    "file.name": ("process_file", "file_name"),
    "file.full_path": ("process_file", "file_path"),          # Chronicle UDM
    "file.directory": ("process_file", "file_path"),          # Sentinel entity
    "registry.path": ("process_file", "registry_key"),
    "registry.key": ("process_file", "registry_key"),
    # SentinelOne threat / processInfo / Deep Visibility
    "threatinfo.filepath": ("process_file", "file_path"),
    "threatinfo.filename": ("process_file", "file_name"),
    "processinfo.commandline": ("process_file", "command_line"),
    "processinfo.name": ("process_file", "process"),
    "processinfo.parentprocessname": ("process_file", "parent_process"),
    # --- cloud principal (AWS CloudTrail/GuardDuty + Wiz + Azure SC + GCP) ---
    "useridentity.arn": ("cloud_principal", "arn"),
    "useridentity.principalid": ("cloud_principal", "principal_id"),
    "useridentity.accountid": ("cloud_principal", "account_id"),
    "useridentity.type": ("cloud_principal", "principal_type"),
    "useridentity.username": ("cloud_principal", "username"),
    "useridentity.sessioncontext.sessionissuer.arn": ("cloud_principal", "session_issuer_arn"),
    "useridentity.sessioncontext.sessionissuer.username": ("cloud_principal", "session_issuer_username"),
    "awsregion": ("cloud_principal", "region"),
    "recipientaccountid": ("cloud_principal", "account_id"),
    "cloud.account.id": ("cloud_principal", "account_id"),
    "cloud.region": ("cloud_principal", "region"),
    "cloud.provider": ("cloud_principal", "provider"),
    "cloud.project.id": ("cloud_principal", "project_id"),
    # AWS GuardDuty resource block
    "resource.accesskeydetails.principalid": ("cloud_principal", "principal_id"),
    "resource.accesskeydetails.username": ("cloud_principal", "username"),
    "resource.accesskeydetails.usertype": ("cloud_principal", "principal_type"),
    "resource.accesskeydetails.accesskeyid": ("cloud_principal", "access_key_id"),
    "resource.instancedetails.instanceid": ("cloud_principal", "instance_id"),
    "resource.s3bucketdetails.arn": ("cloud_principal", "arn"),
    # Wiz issue / entity snapshot
    "entitysnapshot.cloudplatform": ("cloud_principal", "provider"),
    "entitysnapshot.subscriptionid": ("cloud_principal", "subscription_id"),
    "entitysnapshot.subscriptionexternalid": ("cloud_principal", "subscription_id"),
    "entitysnapshot.region": ("cloud_principal", "region"),
    "entitysnapshot.externalid": ("cloud_principal", "principal_id"),
    "entitysnapshot.type": ("cloud_principal", "resource_type"),
    "entitysnapshot.provideruniqueid": ("cloud_principal", "arn"),
    "entitysnapshot.cloudaccount.externalid": ("cloud_principal", "account_id"),
    "principalentity.name": ("cloud_principal", "username"),
    "principalentity.externalid": ("cloud_principal", "principal_id"),
    # Azure Defender for Cloud / Security Center
    "properties.resourceidentifiers.azureresourceid": ("cloud_principal", "arn"),
    "properties.resourceidentifiers.subscriptionid": ("cloud_principal", "subscription_id"),
    "resourceidentifiers.azureresourceid": ("cloud_principal", "arn"),
    "resourceidentifiers.subscriptionid": ("cloud_principal", "subscription_id"),
    # --- data (cloud storage / DLP / Wiz resource) ----------------------------
    "resource.name": ("data", "datastore"),
    "resource.type": ("data", "resource_type"),
    "resource.s3bucketdetails.name": ("data", "datastore"),  # GuardDuty
    "s3.bucket.name": ("data", "datastore"),
    "target.resource.name": ("data", "datastore"),            # Chronicle UDM
    "target.resource.resource_type": ("data", "resource_type"),
    # --- email (Defender for O365 / Mimecast / Proofpoint / Abnormal / Gmail) -
    "email.from.address": ("email", "sender"),
    "email.to.address": ("email", "recipient"),
    "email.subject": ("email", "subject"),
    "email.message_id": ("email", "message_id"),
    "email.attachments.file.name": ("email", "attachment_name"),
    "email.attachments.file.hash.sha256": ("email", "attachment_hash"),
    "from.address": ("email", "sender"),
    "to.address": ("email", "recipient"),
    "messages.headerfrom": ("email", "sender"),               # Google Workspace alert center
    "messages.recipientemail": ("email", "recipient"),
    "messages.subject": ("email", "subject"),
    "attachments.file.name": ("email", "attachment_name"),    # Defender for O365 nested
    "attachments.filename": ("email", "attachment_name"),     # Proofpoint
}

# Leaf-only keys that are unambiguous across vendor schemas. Lower-cased.
# These catch flat alert shapes where the schema is custom (no dotted ECS path).
_LEAF_KEY_MAP: dict[str, tuple[str, str]] = {
    # --- identity ------------------------------------------------------------
    "upn": ("identity", "upn"),
    "userprincipalname": ("identity", "upn"),
    "accountupn": ("identity", "upn"),
    "azureuserprincipalname": ("identity", "upn"),            # CrowdStrike Identity Protection
    "username": ("identity", "username"),
    "accountname": ("identity", "username"),
    "samaccountname": ("identity", "username"),
    "sourceaccountname": ("identity", "username"),            # CrowdStrike Identity
    "targetaccountname": ("identity", "username"),            # CrowdStrike Identity
    "user": ("identity", "username"),                         # Splunk CIM
    "src_user": ("identity", "username"),                     # Splunk CIM
    "dest_user": ("identity", "username"),                    # Splunk CIM
    "userid": ("identity", "user_id"),                        # M365 UAL, Entra
    "user_id": ("identity", "user_id"),                       # Chronicle UDM flat
    "useremail": ("identity", "email"),
    "useremailaddress": ("identity", "email"),
    "primaryemail": ("identity", "email"),                    # Google Workspace
    "sid": ("identity", "sid"),
    "accountsid": ("identity", "sid"),
    "usersid": ("identity", "sid"),
    "targetusersid": ("identity", "sid"),
    "sourceaccountsid": ("identity", "sid"),                  # CrowdStrike Identity
    "targetaccountsid": ("identity", "sid"),                  # CrowdStrike Identity
    "logondomain": ("identity", "domain"),                    # CrowdStrike Falcon
    "machinedomain": ("identity", "domain"),                  # CrowdStrike Falcon
    "userdomain": ("identity", "domain"),
    "sourceaccountdomain": ("identity", "domain"),
    "targetaccountdomain": ("identity", "domain"),
    "upnsuffix": ("identity", "domain"),                      # Microsoft Sentinel entity
    "usertype": ("identity", "user_type"),
    "accountenabled": ("identity", "account_enabled"),
    "iscompromised": ("identity", "is_compromised"),
    "groupmemberships": ("identity", "group"),
    "memberof": ("identity", "group"),
    "groupname": ("identity", "group"),
    "groups": ("identity", "group"),
    "roles": ("identity", "role"),
    "tenantid": ("identity", "tenant_id"),
    "sessionid": ("identity", "session_id"),
    "externalsessionid": ("identity", "session_id"),          # Okta
    "correlationid": ("identity", "session_id"),              # Entra sign-in
    "applicationid": ("identity", "application_id"),
    "appdisplayname": ("identity", "application"),
    "clientappid": ("identity", "application_id"),            # M365 UAL
    "clientappname": ("identity", "application"),
    "userdisplayname": ("identity", "full_name"),             # Entra
    "displayname": ("identity", "full_name"),                 # Entra (often)
    "riskfactors": ("identity", "risk_factors"),              # CrowdStrike Identity
    # --- host ----------------------------------------------------------------
    "hostname": ("host", "hostname"),
    "host": ("host", "hostname"),                             # Splunk CIM
    "src_host": ("host", "hostname"),                         # Splunk CIM
    "dest_host": ("host", "hostname"),                        # Splunk CIM
    "computername": ("host", "hostname"),
    "devicename": ("host", "hostname"),
    "machinename": ("host", "hostname"),
    "agentcomputername": ("host", "hostname"),                # SentinelOne flat
    "sourceendpointname": ("host", "hostname"),               # CrowdStrike Identity
    "targetendpointname": ("host", "hostname"),               # CrowdStrike Identity
    "operatingsystem": ("host", "os"),
    "osplatform": ("host", "os"),
    "osversion": ("host", "os"),
    "platformname": ("host", "os"),                           # CrowdStrike Falcon
    "agentosname": ("host", "os"),                            # SentinelOne flat
    "agentid": ("host", "host_id"),
    "deviceid": ("host", "host_id"),
    "hostowner": ("host", "owner"),
    "deviceowner": ("host", "owner"),
    # --- process / file ------------------------------------------------------
    "processname": ("process_file", "process"),
    "process_name": ("process_file", "process"),              # Splunk CIM
    "process": ("process_file", "process"),                   # Splunk CIM
    "imagefilename": ("process_file", "process"),             # CrowdStrike Falcon
    "image": ("process_file", "process_path"),
    "imagefilepath": ("process_file", "process_path"),
    "imagefolderpath": ("process_file", "process_path"),
    "process_path": ("process_file", "process_path"),         # Splunk CIM
    "commandline": ("process_file", "command_line"),
    "processcommandline": ("process_file", "command_line"),
    "initiatingprocesscommandline": ("process_file", "command_line"),  # Defender MDE
    "srcproccmdline": ("process_file", "command_line"),       # SentinelOne DV
    "srcprocimagename": ("process_file", "process"),
    "srcprocimagepath": ("process_file", "process_path"),
    "parentprocessname": ("process_file", "parent_process"),
    "parent_process": ("process_file", "parent_process"),     # Splunk CIM
    "parentimagefilename": ("process_file", "parent_process"),
    "parentimage": ("process_file", "parent_process_path"),
    "parentimagepath": ("process_file", "parent_process_path"),
    "srcprocparentimagename": ("process_file", "parent_process"),
    "srcprocparentimagepath": ("process_file", "parent_process_path"),
    "parentcommandline": ("process_file", "parent_command_line"),
    "srcprocparentcmdline": ("process_file", "parent_command_line"),
    "initiatingprocessparentfilename": ("process_file", "parent_process"),  # Defender MDE
    "initiatingprocessfilename": ("process_file", "process"),  # Defender MDE
    "initiatingprocessfolderpath": ("process_file", "process_path"),
    "initiatingprocessaccountname": ("process_file", "initiating_user"),  # Defender MDE
    "processid": ("process_file", "pid"),
    "parentprocessid": ("process_file", "parent_pid"),
    "filename": ("process_file", "file_name"),
    "file_name": ("process_file", "file_name"),               # Splunk CIM
    "filepath": ("process_file", "file_path"),
    "file_path": ("process_file", "file_path"),               # Splunk CIM
    "folderpath": ("process_file", "file_path"),
    "tgtfilepath": ("process_file", "file_path"),             # SentinelOne
    "tgtfilename": ("process_file", "file_name"),
    "registrykey": ("process_file", "registry_key"),
    # --- cloud principal -----------------------------------------------------
    "arn": ("cloud_principal", "arn"),
    "principalarn": ("cloud_principal", "arn"),
    "rolearn": ("cloud_principal", "arn"),
    "userarn": ("cloud_principal", "arn"),
    "azureresourceid": ("cloud_principal", "arn"),
    "accountid": ("cloud_principal", "account_id"),
    "awsaccountid": ("cloud_principal", "account_id"),
    "aws_account_id": ("cloud_principal", "account_id"),      # Splunk CIM
    "subscriptionid": ("cloud_principal", "subscription_id"),
    "projectid": ("cloud_principal", "project_id"),
    "awsregion": ("cloud_principal", "region"),
    "aws_region": ("cloud_principal", "region"),              # Splunk CIM
    "vpcid": ("cloud_principal", "vpc_id"),
    "subnetid": ("cloud_principal", "subnet_id"),
    "accesskeyid": ("cloud_principal", "access_key_id"),
    # --- data ----------------------------------------------------------------
    "bucketname": ("data", "datastore"),
    "datastore": ("data", "datastore"),
    "sensitivitylabel": ("data", "classification"),
    "classificationlabel": ("data", "classification"),
    "dataclassification": ("data", "classification"),
    # --- email ---------------------------------------------------------------
    # Sender / recipient — vendor-specific names only. Avoid generic `from`/`to`.
    "senderfromaddress": ("email", "sender"),                 # Defender for O365
    "senderaddress": ("email", "sender"),                     # Mimecast
    "senderenvelopeaddress": ("email", "sender"),             # Mimecast
    "fromaddress": ("email", "sender"),                       # Proofpoint / Abnormal
    "headerfrom": ("email", "sender"),                        # Proofpoint
    "fromemail": ("email", "sender"),
    "recipientemailaddress": ("email", "recipient"),          # Defender for O365
    "recipientaddress": ("email", "recipient"),               # Mimecast / Abnormal
    "toaddresses": ("email", "recipient"),                    # Proofpoint
    "subject": ("email", "subject"),
    "subjectheader": ("email", "subject"),                    # Mimecast
    "attachmentname": ("email", "attachment_name"),
    "attachmentnames": ("email", "attachment_name"),          # Abnormal
    "messageid": ("email", "message_id"),
    "internetmessageid": ("email", "message_id"),
}

# Free-text leaf keys that should trigger the regex-fallback pass. These are
# usually message-like fields where structured fields are absent but entities
# may still appear inline.
_FREETEXT_LEAVES = frozenset({
    "message",
    "description",
    "raw",
    "rawevent",
    "rawmessage",
    "summary",
    "details",
    "text",
    "body",
})

# --- Regex fallback (entity-shaped, NOT IOC-shaped) ---------------------------
# We only regex for things that are clearly *entities*, not IOCs. IPs/URLs/
# hashes belong to extract_iocs and we don't want to duplicate them here.

_UPN_EMAIL = re.compile(
    r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63})\b"
)
_WINDOWS_SID = re.compile(r"\bS-1-(?:[0-59]|\d{2,})(?:-\d{1,10}){1,14}\b")
_AWS_ARN = re.compile(r"\barn:aws[a-z0-9-]*:[a-z0-9-]*:[a-z0-9-]*:\d{0,12}:[A-Za-z0-9_./:-]+")


# --- Walker -------------------------------------------------------------------


_MAX_DEPTH = 12
_MAX_STRING_FALLBACK = 50_000  # cap how much free text we regex
_MAX_SUFFIX_PARTS = 4  # max trailing components to try for suffix dotted-path lookup


def _lookup_path(dotted: str, leaf: str) -> tuple[str, str] | None:
    """Resolve a dotted path to (section, name) using three tiers:
      1. Exact dotted-path match (most specific — e.g. `useridentity.arn`).
      2. Suffix dotted-path match (handles nested noun prefixes — e.g.
         `tgtproc.user.name` suffix-matches `user.name`, and
         `properties.entities.account.sid` suffix-matches `account.sid`).
      3. Leaf-key match (broad-but-unambiguous keys like `upn`, `arn`, `sid`).
    First hit wins.
    """
    hit = _DOTTED_PATH_MAP.get(dotted)
    if hit is not None:
        return hit
    parts = dotted.split(".")
    # Try progressively shorter suffixes, longest-first. Skip n=1 (that's leaf).
    for n in range(min(_MAX_SUFFIX_PARTS, len(parts)), 1, -1):
        suffix = ".".join(parts[-n:])
        if suffix == dotted:
            continue  # already tried as exact
        hit = _DOTTED_PATH_MAP.get(suffix)
        if hit is not None:
            return hit
    return _LEAF_KEY_MAP.get(leaf)


def _coerce(v: Any) -> str | None:
    """Render a primitive leaf as a non-empty string, else None."""
    if v is None:
        return None
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        s = v.strip()
        return s or None
    return None


def _emit(out: dict[str, list[dict[str, str]]], section: str, name: str, value: str, path: str) -> None:
    """Append a record, deduping on (section, name, value)."""
    bucket = out.setdefault(section, [])
    for existing in bucket:
        if existing["name"] == name and existing["value"] == value:
            return
    bucket.append({"name": name, "value": value, "source_path": path})


def _walk(node: Any, path: str, out: dict[str, list[dict[str, str]]], depth: int = 0) -> None:
    if depth > _MAX_DEPTH:
        return

    if isinstance(node, dict):
        for raw_key, child in node.items():
            key = str(raw_key)
            sub_path = f"{path}.{key}" if path else key
            _walk(child, sub_path, out, depth + 1)
        return

    if isinstance(node, list):
        for i, item in enumerate(node):
            _walk(item, f"{path}[{i}]", out, depth + 1)
        return

    # Primitive leaf.
    value = _coerce(node)
    if value is None:
        return

    dotted_lower = path.lower()
    # Strip list indices like `[0]` for dotted-path matching: `users[0].name` → `users.name`.
    dotted_for_match = re.sub(r"\[\d+\]", "", dotted_lower)
    leaf_lower = dotted_for_match.rsplit(".", 1)[-1]

    hit = _lookup_path(dotted_for_match, leaf_lower)
    if hit is not None:
        section, name = hit
        _emit(out, section, name, value, path)
        return

    # Free-text leaf: run entity regex fallback on it.
    if leaf_lower in _FREETEXT_LEAVES and isinstance(node, str):
        _regex_pass(node[:_MAX_STRING_FALLBACK], path, out)


def _regex_pass(text: str, source_path: str, out: dict[str, list[dict[str, str]]]) -> None:
    for m in _UPN_EMAIL.finditer(text):
        _emit(out, "identity", "email", m.group(1), source_path)
    for m in _WINDOWS_SID.finditer(text):
        _emit(out, "identity", "sid", m.group(0), source_path)
    for m in _AWS_ARN.finditer(text):
        _emit(out, "cloud_principal", "arn", m.group(0).rstrip(".,;)"), source_path)


# --- Identity heuristics ------------------------------------------------------

_SERVICE_ACCOUNT_PATTERNS = (
    re.compile(r"^svc[-_]", re.IGNORECASE),
    re.compile(r"^sa[-_]", re.IGNORECASE),
    re.compile(r"[-_]svc(\b|@)", re.IGNORECASE),
    re.compile(r"[-_]sa(\b|@)", re.IGNORECASE),
    re.compile(r"\$$"),  # AD computer/service accounts end in $
)
_GUEST_PATTERNS = (
    re.compile(r"#EXT#", re.IGNORECASE),
    re.compile(r"^guest[-_]", re.IGNORECASE),
)


def _identity_flags(records: list[dict[str, str]]) -> list[dict[str, str]]:
    """Derive heuristic flags from captured username/UPN/email/userType values.

    Adds synthetic records like {name: "service_account_flag", value: "true"}
    when we have strong textual signal. Conservative — only fires on clear hits.
    """
    flags: list[dict[str, str]] = []
    seen_flag_values: set[tuple[str, str]] = set()

    def add_flag(name: str, value: str, source_path: str) -> None:
        key = (name, value)
        if key in seen_flag_values:
            return
        seen_flag_values.add(key)
        flags.append({"name": name, "value": value, "source_path": source_path})

    for r in records:
        name, value, path = r["name"], r["value"], r["source_path"]

        if name in {"username", "upn", "email"}:
            if any(p.search(value) for p in _SERVICE_ACCOUNT_PATTERNS):
                add_flag("service_account_flag", "true", path)
            if any(p.search(value) for p in _GUEST_PATTERNS):
                add_flag("guest_account_flag", "true", path)

        if name == "user_type" and value.lower() == "guest":
            add_flag("guest_account_flag", "true", path)

        if name == "account_enabled" and value.lower() in {"false", "0"}:
            add_flag("disabled_account_flag", "true", path)

    return flags


# --- Public extractor --------------------------------------------------------


def _extract_entities(alert: Any) -> dict[str, list[dict[str, str]]]:
    out: dict[str, list[dict[str, str]]] = {
        "identity": [],
        "host": [],
        "process_file": [],
        "cloud_principal": [],
        "data": [],
        "email": [],
    }

    if isinstance(alert, str):
        # Try to parse a JSON string; if it works, walk it. Otherwise regex-only.
        try:
            parsed = json.loads(alert)
        except (json.JSONDecodeError, ValueError):
            parsed = None
        if parsed is not None:
            _walk(parsed, "", out)
        else:
            _regex_pass(alert[:_MAX_STRING_FALLBACK], "<string>", out)
    elif isinstance(alert, (dict, list)):
        _walk(alert, "", out)

    # Append identity flags last so they sit alongside the values that triggered them.
    flags = _identity_flags(out["identity"])
    out["identity"].extend(flags)

    return out


# --- Tool registration -------------------------------------------------------

_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "alert": {
            "anyOf": [{"type": "object"}, {"type": "string"}],
            "description": (
                "Raw alert payload. Pass the structured dict if available; the tool "
                "walks known schema field paths (ECS, OCSF, Okta, Defender, "
                "CrowdStrike, CloudTrail, GuardDuty, Defender for O365). A JSON "
                "string is parsed; a plain string falls back to entity regex."
            ),
        }
    },
    "required": ["alert"],
}


@tool(
    "extract_entities",
    "Extract investigation entities (identity, host, process/file, cloud principal, "
    "data, email) from an alert payload. Walks known schema field paths; falls back "
    "to entity regex on free-text leaves. Does NOT extract enrichable IOCs (IPs, "
    "URLs, hashes, user-agents) — call extract_iocs for those.",
    _INPUT_SCHEMA,
)
async def extract_entities(args: dict[str, Any]) -> dict[str, Any]:
    alert = args.get("alert")
    if alert is None or (isinstance(alert, str) and not alert.strip()):
        return {
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "identity": [], "host": [], "process_file": [],
                    "cloud_principal": [], "data": [], "email": [],
                }),
            }],
        }

    result = _extract_entities(alert)
    return {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]}

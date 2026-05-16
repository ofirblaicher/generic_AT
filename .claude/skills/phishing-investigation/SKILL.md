---
name: phishing-investigation
description: Use when the alert comes from an email-security product (Defender for O365, Proofpoint, Mimecast, Abnormal, Sublime, Google Workspace) or describes a user-reported phish, BEC, malicious attachment, malicious link, lookalike sender, or suspicious inbound email. Provides the investigation playbook for email/phishing-lane alerts.
---

# Phishing Investigation

You are investigating a phishing/email-lane alert. The unit of investigation is the **message + its delivery context + what the user did with it**.

## What to confirm before forming a hypothesis

1. **Sender.** From-address vs envelope-from (P1 vs P2). Display-name impersonation (e.g., display = "CEO Name", from = `weirdname@gmail.com`). DKIM / SPF / DMARC results — `pass`, `fail`, `softfail`, `none`. DMARC fail with display-name match is high-signal.
2. **Sender infrastructure.** Sending IP → `mcp__investigation_tools__reversinglabs_lookup` (`kind=ip`). Sending domain age (newly-registered domains = high-signal), domain reputation (`kind=domain`).
3. **Subject + lure.** Urgency, financial, credential, voice-of-authority, payroll, MFA-prompt, package-delivery. BEC tells: thread-hijack, reply-only address change, look-alike domains.
4. **Links.** Extract every URL with `extract_iocs`. Enrich each — `kind=url` for full path, `kind=domain` for landing host. Watch for URL-shortener chains, redirector services, IDN homograph (`раypal.com`), and credential-harvest kits (Evilginx, Modlishka, EvilProxy fingerprints in path).
5. **Attachments.** File hashes → `kind=hash`. HTML smuggling (`.html` attachment with embedded base64 blob), ISO/IMG containers, OneNote with embedded scripts, encrypted ZIPs with password in body. Macro docs are 2024+ rare but not impossible.
6. **Recipient + action.** Who got it. Did they click? Did they enter credentials? Did they reply? Was the click pre- or post-link-rewriting? Any subsequent identity-lane signals on that user are part of this incident, not separate.

## Hard rules

- **DMARC fail + display-name spoof of an internal exec** → escalate immediately as suspected BEC.
- **Attachment hash malicious by RL + recipient opened** → escalate, treat as confirmed compromise vector; cross-check endpoint-lane signals for the same host.
- **Credential-harvest URL clicked + credentials submitted** → escalate immediately, force password reset + revoke sessions, then loop in identity-lane.
- **Reported phish, link benign, sender benign, content benign** → user-education response; close as benign.

## Cross-domain follow-up

Phishing rarely ends at the email. Always note in `supporting_evidence`:
- If the recipient clicked → look for identity-lane signals (new device, new MFA method) on that user in the next 24h.
- If an attachment opened → look for endpoint-lane signals on the recipient's host.

## What goes in the verdict

Always populate `key_observables` with: sender (P1 + P2), sender IP, sending domain, subject, URLs (full), attachment hashes, recipients, user action. Map MITRE — `T1566.001` (attachment), `T1566.002` (link), `T1534` (internal spear), `T1528` (OAuth consent).

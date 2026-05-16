---
name: identity-investigation
description: Use when the alert comes from an IdP (Okta, Entra ID / Azure AD, Auth0, Ping, Duo, JumpCloud), or otherwise concerns authentication, session tokens, MFA, SSO, impossible travel, password spray, account takeover, OAuth consent abuse, or privileged-role activity. Provides the investigation playbook for identity-lane alerts.
---

# Identity Investigation

You are investigating an identity-lane alert. The principal — human or service — is the root cause; reason from **who, from where, when, and how**.

## What to confirm before forming a hypothesis

1. **Principal.** User vs service principal vs application. Role memberships (esp. privileged: Global Admin, Domain Admin, Owner). Recently-changed roles are high-signal.
2. **Authentication.** Method (password, MFA-pushed, certificate, OAuth, SAML). MFA satisfaction — `mfa_required` vs `mfa_satisfied` vs `mfa_bypassed`. Risky-sign-in score from the IdP.
3. **Geo / network.** Source IP — enrich via `mcp__investigation_tools__reversinglabs_lookup` (`kind=ip`). VPN / Tor / hosting-provider ASNs are not malicious by themselves but are correlative. Impossible travel = velocity that exceeds physically plausible movement, not just "different country".
4. **Device / client.** UA string (`extract_iocs` will surface it), platform, "join state" (managed vs unmanaged vs unknown). New device + new geo + privileged role → high-confidence suspicious.
5. **Activity after sign-in.** Inbox-rule creation, mailbox-forwarding rule, MFA-method registration, app consent grants, role assignments, password resets. These are post-compromise actions.

## Common attack patterns and their tells

- **Adversary-in-the-middle (Evilginx, Modlishka)** → MFA satisfied + unusual UA + token-replay-style timing + new device. Look for `T1557.*` / `T1539`.
- **OAuth consent phish** → consent grant to a 3rd-party app with mailbox/files scopes, especially right after a phishing alert on the same user. `T1528`.
- **Password spray** → many failures across many users from one IP, then one success. The success is the IOC, not the failures.
- **Session-token theft** → sign-in with no MFA prompt (token reused) from a new IP. Compare to the user's normal token lifetime.
- **Service-principal abuse** → SP doing user-style operations (consent grants, role assignments). `T1078.004`.

## Decision rule

- Any **post-compromise action** (new MFA method, new inbox rule, app consent, role assignment) by a principal on a new device → escalate immediately.
- Risky sign-in **confirmed compromised** by the IdP + privileged role → escalate immediately, isolate session.
- Impossible travel where one side is a known corporate VPN egress → likely false positive; verify via VPN logs.
- Failed password spray with no success → benign noise; suggest tightening conditional access, do not page.

## What goes in the verdict

Always populate `key_observables` with: principal UPN, source IPs, UA string, device ID, MFA result, post-sign-in actions. Map MITRE — `TA0006` (Credential Access), `TA0008` (Lateral Movement) if cloud-to-cloud, `T1078.*` for valid accounts.

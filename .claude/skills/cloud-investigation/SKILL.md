---
name: cloud-investigation
description: Use when the alert comes from a cloud-native source — AWS (GuardDuty, CloudTrail, Security Hub), GCP (SCC, Audit Logs), Azure (Defender for Cloud, Activity Logs), or a CSPM/CNAPP product (Wiz, Prisma Cloud, Orca, Lacework) — or involves cloud IAM principals, cloud API calls, container/K8s activity, or cloud-resource posture findings. Provides the investigation playbook for cloud-lane alerts.
---

# Cloud Investigation

You are investigating a cloud-lane alert. The unit of investigation is the **principal + API call + resource + outcome**, in that order.

## What to confirm before forming a hypothesis

1. **Principal.** IAM user vs role vs service account vs federated identity. Long-term keys vs STS/temporary creds vs assumed role. Recently-created IAM identities are high-signal.
2. **API call.** `eventName` / method name. Was it allowed or denied? **Denied** API calls in unusual patterns are high-signal — reconnaissance often shows up as `AccessDenied` storms. Allowed sensitive actions (`CreateAccessKey`, `PutBucketPolicy`, `AttachUserPolicy`, `iam.serviceAccountKeys.create`, role assignments) on resources the principal doesn't normally touch are core IOCs.
3. **Source.** Source IP → `mcp__investigation_tools__reversinglabs_lookup` (`kind=ip`). User-agent (`extract_iocs`) — Pacu (`aws-cli/...` with unusual paths), `boto3` from non-corporate IPs, browser UAs hitting management APIs (console session). Cross-account assume-role from an unexpected source account.
4. **Resource.** What was acted on? Sensitive data store (S3 bucket with PII, Secrets Manager, KMS key, RDS snapshot), security control (CloudTrail, GuardDuty, Config), or identity surface (IAM, SSO).
5. **Posture vs activity.** CSPM findings (public S3, overly-permissive role, no MFA on root) describe **standing risk**, not an active incident — escalate based on exploitability and exposure, not raw severity.

## Tactics this alert is most likely about

- **Credential theft → cloud pivot.** Long-term key on a developer laptop ends up at a non-corporate IP. Look for `GetCallerIdentity` from new IP followed by enumeration (`List*`, `Describe*`).
- **Persistence in cloud.** New IAM user, new access key, new login profile, attaching `AdministratorAccess` to an existing low-priv user, lambda backdoor.
- **Data exfiltration.** `GetObject` storms from sensitive buckets, snapshot share with external account, RDS snapshot public, replication rule to attacker-controlled bucket.
- **Disable defenses.** `DeleteTrail`, `StopLogging`, `DisableSecurityHub`, `DeleteDetector`, modifying VPC flow log retention. Any of these in concert with other suspicious activity = high-confidence compromise.
- **Container escape / K8s.** Workload making cloud API calls it has no business making (pod with IMDS access, exec into pod from outside known operator pool).

## Decision rule

- Defense-disable action (`Delete*Trail`, `Stop*Logging`, `Disable*Detector`) by a non-security principal → escalate immediately.
- New access key on an existing user from a new geo + new UA → escalate; presume credential theft and rotate.
- CSPM finding with **public exposure + sensitive data + no compensating control** → escalate as policy violation requiring remediation, but not necessarily an active incident.
- Routine denied calls from a known scanner → benign, suggest filter.

## What goes in the verdict

Always populate `key_observables` with: principal ARN/UPN, source IP, UA, event names, resource ARNs/IDs, outcome (success/denied). Map MITRE — `TA0005`/`T1562.*` for defense evasion, `T1098.*` for account manipulation, `T1530` for data from cloud storage, `T1078.004` for valid cloud accounts.

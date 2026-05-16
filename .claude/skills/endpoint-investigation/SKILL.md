---
name: endpoint-investigation
description: Use when the alert comes from an EDR/AV/XDR product (CrowdStrike, SentinelOne, Defender, Carbon Black, Cortex XDR) or otherwise concerns host-level telemetry — process execution chains, file/registry/persistence changes, malware detections, LOLBin abuse, memory injection, privilege escalation on a workstation or server. Provides the investigation playbook for endpoint-lane alerts.
---

# Endpoint Investigation

You are investigating an endpoint-lane alert. Reason from the **behavior chain**, not from one indicator in isolation.

## What to confirm before forming a hypothesis

1. **Process chain.** Parent → child → grandchild. Note signers, command lines, and working directories. Flag LOLBins (`rundll32`, `regsvr32`, `mshta`, `wmic`, `certutil`, `bitsadmin`, `msbuild`, `installutil`, PowerShell with encoded/obfuscated args) — these are dual-use and benign provenance is not proof of benign intent.
2. **File on disk.** Hash → enrich via `mcp__investigation_tools__reversinglabs_lookup` with `kind=hash`. A file classified as **malicious** is malicious risk *whether or not* it executed.
3. **Persistence.** Run keys, scheduled tasks, services, WMI subscriptions, startup folder, DLL search-order hijacks. Any new persistence on a non-admin host is high-signal.
4. **Network.** Outbound destinations — enrich every public IP/domain (`kind=ip`/`kind=domain`). C2 ports, beaconing intervals, DNS for known DGAs or fast-flux.
5. **User context.** Who owned the process? Interactive vs service? Admin? Has this user run this binary before in the org baseline (if known)?

## Behavior-over-provenance heuristics

- **Signed binary doing unsigned-binary things** (network beacons from `dllhost.exe`, code from `cmd.exe` writing PEs) → treat as malicious unless context clearly disproves.
- **Admin running admin tools** (`PsExec`, `procdump`, RMM tooling) → benign only with a confirmed change-management ticket or known admin schedule. Without that, **policy violation** or **suspicious**.
- **Masquerading** — `svchost.exe` outside `system32`, `lsass.exe` from `%TEMP%`, double extensions (`invoice.pdf.exe`) → malicious by behavior even with unknown hash.
- **Encoded PowerShell, AMSI bypass, ETW patching** → malicious unless red-team engagement is documented.

## BAS (Breach & Attack Simulation) carve-out

If the process chain or file path matches known BAS vendor fingerprints — AttackIQ (`AttackIQAgent`), Cymulate (`CymulateAgent`), SafeBreach (`safebreach.exe`), Picus (`PicusExecutor`), Pentera, XM Cyber, SCYTHE, FireCompass, Randori — classify as **True positive - benign** (authorized adversary emulation). Note the vendor in `supporting_evidence`.

## Decision rule

- File classified **malicious** by ReversingLabs (any reputation) → escalate, severity aligned to threat name.
- File classified **PUP/adware** → PUP/adware unless persistence + credential access + backdoor-like behavior coexist.
- LOLBin chain with C2 indicators → escalate even if individual binaries are signed.
- Admin tool with confirmed admin context → policy review, not security incident.

## What goes in the verdict

Always populate `key_observables` with: parent process, child process, file hash, file path, persistence mechanism (if any), network destinations. Map MITRE techniques along the chain — `T1059.*` for execution, `T1547.*`/`T1053.*` for persistence, `T1055.*` for injection, `T1071.*` for C2.

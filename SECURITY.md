# Security policy, authorisation & rules of engagement

## 1. Authorised use only

RedStrike performs active security testing. Running it against a system you do not own, or do
not hold **written** permission to test, is a criminal offence in most jurisdictions
(Computer Fraud and Abuse Act in the US, Computer Misuse Act in the UK, and equivalents
elsewhere).

The framework enforces this in three ways:

1. `run` refuses to start active phases without `--i-have-authorization`.
2. `--authorization-ref` must contain a real reference (contract or ticket id, minimum 4
   characters), and it is printed on the report cover.
3. `ScopeGuard` rejects any target outside the declared scope before a packet is sent.

These are guard rails, not a licence. The responsibility is yours.

### What a valid authorisation contains

- Named client entity and the signatory with authority to approve testing
- Exact scope: domains, IP ranges, cloud accounts, and explicit exclusions
- Test window (dates, hours, timezone) and blackout periods
- Permitted techniques and prohibited techniques (e.g. "no DoS, no social engineering")
- Named emergency contact and an escalation procedure
- Data-handling rules: what may be collected, where it is stored, when it is destroyed

## 2. Rules of engagement RedStrike assumes

| Rule | Implementation |
|---|---|
| Never exceed scope | `ScopeGuard.check()` on every host; exclusions always win |
| Don't break things | No DoS, no fuzzing floods, no destructive payloads; injection validation uses read-only confirmation |
| Don't lock out users | Default-credential checks are one attempt per pair, throttled |
| Don't hide your tracks | Anti-forensics is not implemented; a defender timeline is produced instead |
| Don't exfiltrate data | Evidence captured is the minimum needed to prove the finding |
| Protect the operator | Tor enforced by default; engagement aborts if Tor is not confirmed |
| Protect the evidence | Append-only JSONL audit log, per-phase artefacts, hash-able workspace |

**Stop conditions.** Halt the engagement and contact the client immediately if you find:
live malware or an active intrusion, evidence of a real data breach, PII you were not
authorised to access, or any sign the target is degrading in availability.

## 3. Data handling

- Engagement workspaces (`engagements/<target>-<stamp>/`) contain sensitive material: open
  ports, banners, potential credentials, evidence snippets. Treat them as client confidential.
- `loot/` is for validated artefacts only. Never store full credential dumps.
- Reports are classified `CONFIDENTIAL` by default; change `report.classification` per contract.
- Delete workspaces at the end of the contractual retention window, and record the deletion.

## 3b. Depth-of-access validation channel

`redstrike validation` exists so a purple-team exercise can measure how deep an intrusion would
reach and whether defenders see it. Its rules are non-negotiable:

- **Written approval per exercise.** Name the exact hosts, the window, the labelled artefact
  (`RS-VALIDATION-<campaign>`) and the person on the SOC who expects to see it.
- **Labelled, not stealthy.** Every artefact carries the label in its filename, process title and
  traffic. If a client asks for an unlabelled implant, that is a different engagement with a
  licensed C2 platform — not this framework.
- **Time-boxed.** Sessions carry a hard TTL (default 45 min). Beacons self-delete on exit.
- **Scope-checked.** Beacons from hosts outside the engagement scope are rejected and logged.
- **Shell is opt-in.** Interactive commands are disabled unless `--allow-shell` is passed, and
  every command is recorded in the report.
- **Cleanup is a deliverable.** Run the generated `cleanup.sh` on every target and attach its
  output. An unverified cleanup is an incomplete engagement.
- **Never** point a beacon at infrastructure you do not control, and never leave one running past
  the agreed window.

## 4. Operator security

- `~/.redstrike/config.yaml` is written mode `0600` — it can contain an AI provider key and a
  Tor control password. Never commit it.
- Prefer `REDSTRIKE_AI_KEY` in the environment over the config file.
- The dashboard binds `127.0.0.1` by default. Exposing it on `0.0.0.0` without `--token` lets
  anyone who can reach the port read your findings — always set a token when you widen the bind.
- Scanner API credentials are read from `REDSTRIKE_*` environment variables only; they are never
  written to the config file or the report.
- With `tor.require_tor: true` (default) the framework refuses to continue when
  `check.torproject.org` reports `IsTor=false`, so a broken proxy cannot leak your address.
- Rotate circuits between sensitive requests; `redstrike tor monitor` does it continuously.
- Tor does not protect you from application-layer mistakes: don't log into personal accounts
  from the testing host, and don't run the framework as root unless a scan requires it
  (`sudo -E` preserves the environment).

## 5. Reporting vulnerabilities in RedStrike

If you find a security issue **in this framework**, please report it privately:

1. Open a [security advisory](https://github.com/alireza-bokharaei/red-team-ai/security/advisories/new)
   on GitHub, or contact the maintainer through the repository.
2. Include the version (`redstrike version`), a minimal reproduction, and impact.
3. Do not open a public issue before a fix is released.

We aim to acknowledge within 72 hours and to ship a fix within 30 days for confirmed issues.
There is no bug-bounty programme.

## 6. Scope of this policy

This document covers the RedStrike framework itself. It does not grant any permission to test
third-party systems, and it does not transfer responsibility for an engagement from the
operator to the maintainers.

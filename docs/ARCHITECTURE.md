# Architecture

## Layers

```
                    ┌──────────────────────────────────────────┐
                    │                  cli.py                  │
                    │  run · resume · list · show · tor · tools │
                    └────────────────────┬─────────────────────┘
                                         │
                    ┌────────────────────▼─────────────────────┐
                    │             orchestrator.py              │
                    │  profiles · phase registry · workspace   │
                    └────────────────────┬─────────────────────┘
                                         │  builds Context
        ┌────────────────────────────────▼────────────────────────────────┐
        │                              core.py                            │
        │   Context (campaign, scope, runner, http, intel, tor, console)   │
        │   PhaseAgent (timing, status, error isolation, persistence)      │
        └───────┬───────────────┬──────────────┬──────────────┬───────────┘
                │               │              │              │
        ┌───────▼──────┐ ┌──────▼─────┐ ┌──────▼──────┐ ┌─────▼──────┐
        │   phases/    │ │   tools/   │ │   intel/    │ │    tor/    │
        │ 10 agents    │ │ registry   │ │ cvss        │ │ controller │
        │              │ │ runner     │ │ feeds       │ │ manager    │
        │              │ │ http       │ │             │ │ rotator    │
        └───────┬──────┘ └──────┬─────┘ └─────────────┘ └────────────┘
                │               │
        ┌───────▼───────────────▼──────────────────────────────────────┐
        │  models.py (Campaign · Finding · Host · Port)                 │
        │  scope.py  (authorisation + scope gate)                       │
        │  workspace.py (directories · audit log · state)               │
        └──────────────────────┬───────────────────────────────────────┘
                               │
                    ┌──────────▼───────────┐
                    │      report/         │
                    │ generator · templates│
                    │ markdown · assets    │
                    └──────────────────────┘
```

## Data flow of one engagement

1. **CLI** parses flags, loads config, applies playbook overrides.
2. **ScopeGuard** validates the target; the authorisation gate runs if any active phase is
   scheduled and `--dry-run` is not set.
3. **Orchestrator** creates the `Campaign` and a timestamped `Workspace`, starts Tor if enabled,
   verifies `IsTor=true`, then builds the shared `Context`.
4. Each **PhaseAgent** runs in registry order. It reads `Context` (subdomains, live hosts, URLs,
   credentials discovered so far) and writes findings back into the same `Campaign`.
5. After every phase the campaign is serialised to `campaign.json` and an entry is appended to
   `audit.log` — an interruption never loses more than one phase.
6. **ReportingAgent** asks the analyst (LLM or offline) for narrative, then renders all formats.
7. **RemediationAgent** buckets findings into time windows with control mappings.

## New subsystems (v2.1)

```
          ┌──────────── dashboard/ ────────────┐
 browser ─┤ stdlib HTTP · state.py · SPA      ├─ reads campaign.json + audit.log
          └───────────────┬───────────────────┘
                          │ (read-only)
   cli ──► orchestrator ──┼──► swarm.py ────► phase agents (threads | tmux | screen)
                          │
                          ├──► intel/scanners.py ──► import + cross-reference
                          ├──► ai/backend.py ──────► local model | offline skills pack
                          └──► validation/ ────────► labelled TTL channel + sessions.jsonl
```

Four rules kept everything composable:

1. **The dashboard is a viewer, never an owner.** It reads the same files the orchestrator writes,
   so it can be started before, during or after an engagement, and it cannot corrupt a run.
2. **The swarm only parallelises what is safe.** Dependency stages are a static list, not a
   heuristic; a phase can never start before its inputs exist.
3. **Scanner import is a normaliser.** Every parser produces `Finding` objects, so imported data
   flows through the same triage, scoring and report path as hand-found issues.
4. **Validation artefacts are self-describing.** The label, TTL and cleanup script travel with the
   artefact, so an operator who never reads the docs still leaves nothing behind.

## The reporting layer (v2.2)

```
Campaign ──► voice.narrative_for(finding) ──► Narrative ──► HTML / Markdown templates
                  │                                            │
                  ├─ classify() → Technique profile             └─► fix_plan (priority table)
                  ├─ humanise_title()                                  ▲
                  ├─ split_steps()                                     │
                  └─ SEVERITY_VERDICT / blast radius          voice.fix_order()
```

Two rules keep it honest:

1. **The machine never invents a fact.** Every sentence is derived from a field on the finding or
   from a static technique profile. Nothing is generated at render time that could differ between
   two runs of the same campaign.
2. **The style gate is a test, not a suggestion.** `voice.lint` rejects sales language, hedging and
   run-on sentences; `test_report_voice.py` fails the build if a generated narrative trips it.
   Readability is measured, printed in the report, and asserted in tests.

Bug-bounty output is a *view* over the same `Narrative` objects, with a platform profile selecting
which sections appear and in what order. Adding a platform is a five-line entry in `PROFILES`.

## Correlation and verification (v2.3)

```
findings ──► intel/chains.py ──► Chain(steps, assumptions, root fix) ──► report §04
    │                │
    │                └─ capabilities(finding) → pattern match → relatedness filter
    │
    ├──► retest.plan() ──► checks ──► execute() ──► baseline.json
    │                                     │
    │                                     └──► compare() ──► fixed / regressed / not testable
    │
    └──► intel/codereview.py ──► file:line + suggested fix ──► same Finding pipeline
```

Two invariants hold this together:

1. **A chain never mutates a finding.** Combined severity lives on the chain, individual
   severities stay as measured, so historic comparisons stay valid.
2. **A check answers one question, read-only.** Retest probes never send payloads or change
   state; a retest must not be able to break the thing it verifies. Anything that cannot be
   expressed that way is `manual`, never "assumed fixed".

## Deployment and durability (v2.4)

Three shapes are supported from the same codebase: workstation (Kali, venv), server (systemd,
system account, hardened unit), container (two-stage build, read-only root, uid 10001). The
differences are configuration defaults, not code paths — a server run and a laptop run produce
identical artefacts.

`backup.py` treats an engagement host as five things worth saving: source, environment,
configuration, toolchain and workspaces. The manifest records a SHA-256 for every member so
`verify` can detect corruption years later; credentials are redacted unless explicitly opted
in; restore is non-destructive and path-traversal guarded.

## Coverage measurement and durable execution (v2.5)

```
campaign ──► intel/attack.py ──► 14 tactics × status × score ──► heat map + gap note
                  │
                  └── techniques_for(finding) → T-ids → detection + control

queue.add() ──► jobs/<id>.json ──► claim() ──► execute ──► finish()
                    ▲                  │
                    │                  └─ heartbeat; a dead worker's job is requeued
                    └── .pacing.json: one token bucket per host, survives restarts
```

Three rules, each chosen because the naive version is subtly dishonest:

1. **Coverage needs evidence, not a phase name.** A phase running marks a tactic `partial`;
   only a finding marks it `tested`. That is why the score is not flattering.
2. **Blind spots are reported as findings about the assessment.** An untested tactic is an
   unknown. Presenting it as "no findings" is how reports mislead the people who paid for them.
3. **Resume is a filesystem property, not a feature.** Atomic per-job files plus heartbeat
   detection mean the worst case is one re-run phase, never a lost campaign.

## Identity, intent and federation (v2.6)

```
identities × endpoints ──► authz.collect() ──► probes ──► compare_endpoint() ──► findings
                                │                              │
                                ├── baseline sweep             ├── different bytes per object?
                                └── cross-substitution         ├── identical bytes across owners?
                                    (bob asks alice's id)      └── declared min_role violated?

logic/playbooks/*.yaml ──► terminal verdicts ──► LogicRun ──► findings + coverage
                                                                  │
                                                    blocked ≠ untested-but-fine

saml/oauth artefacts ──► federation.review() ──► Check(status) ──► findings
                                │                    ├── pass    proven from the artefact
                                └── decode: XML,     ├── fail    proven defect
                                    b64, deflate     └── unknown cannot be settled passively
```

Three rules, each chosen because the obvious alternative produces a report the client cannot
trust:

1. **Proof is byte equality, never shape equality.** The first two implementations of the
   authorisation engine compared status codes and body *shapes*, and both reported the public
   status endpoint as a privilege escalation. The rule is now: identical content digest, on an
   endpoint that demonstrably serves per-object data, reached by an identity that does not own
   the object.
2. **Intent must be declared to be a high-severity claim.** A path called `/admin/` is a hint,
   not a policy. When the client states `min_role: admin`, a lower role receiving the exact
   payload is a high finding; without that statement the same observation is a medium review
   item, labelled as such.
3. **"Could not test" is an output, not a gap to hide.** Blocked logic steps and `unknown`
   federation checks are carried into the report as coverage statements, because the reader is
   paying for an accurate map of what is unknown.

## Proof engines: tokens and web probes (v2.7)

```
jwt ──► parse ──► header/claim checks ──► crack(dictionary) ──► forge(claim) ──► finding
                        │                      │
                        └── unknown = review   └── offline only: hashes a token you hold

urls ──► parameterised() ──► control pair ──► payload pair ──► repeat ──► confirmed
                                  │                              │
                                  └── unstable baseline → skipped └── one-off → discarded
```

Two rules, both paid for with real false positives during development:

1. **A difference is not a vulnerability; a *reproducible* difference is.** The first SQLi probe
   fired on every page that echoed the payload, because two payloads naturally produce two
   different echoes. The fix is to strip the payload's own echo from the body before hashing,
   then require the control pair to be identical and the payload pair to be stable across a
   re-request. An error page alone is only ever *suspected*.
2. **Encoding is the question for XSS, not reflection.** `html.escape(payload)` appearing in the
   body means the application did the right thing; reporting it trains the client to ignore us.
   The probe compares against the escaped form first and only escalates on the raw payload.

The token engine follows the same discipline from the other direction: it refuses to call a
secret weak because it *looks* short. It tries the dictionary, and only when a candidate
reproduces the signature does the finding exist — then it re-signs the token with a changed claim
so the report can show the consequence instead of asserting it.

## Reachability, delivery trend and scaffolding (v2.8)

```
finding ──► reachability.open(finding, kind) ──► canary URL ──► delivered to the target
                     │                                              │
                     │                                              ▼
              listener (ValidationServer)  ◄──── request arrives with the label ────┐
                     │                                                              │
                     └──► proven (callback) / inconclusive (nothing) / failed  ◄────┘

campaign ──► regress.Snapshot.of() ──► history/<stamp>-<label>.json
                    │                            │
                    └── previous(workspace) ─────┘──► compare() ──► new | regressed |
                                                     worsened | improved | fixed     │
                                                                                     ▼
                                                        §5h delivery trend + risk delta
```

Four rules, each one a bug that was found by running the thing rather than reading it:

1. **A reflection is not a callback.** The first version counted a label echoed in the response
   body as proof of SSRF. An echo proves the application printed the string; only a request that
   arrives at the listener proves it tried to fetch it. The echo is kept as *context*.
2. **Your own tunnel is not the target.** A published canary can be hit by the operator opening
   their own URL. Those callbacks are recorded and explicitly excluded from proof.
3. **The previous run is the newest snapshot that is strictly older.** Recording a snapshot and
   then asking for "the previous one" returns the snapshot just written, which compares a run
   with itself and always reports "nothing changed". Ordering is by a recorded sequence number,
   not by the human timestamp — two runs in the same second are normal in tests and in CI.
4. **A scaffolder may not emit anything the loader rejects.** Both writers validate through the
   real loader and delete their output on failure; every inserted scalar is quoted, because a
   title like `Business-logic flaw: expiry-reset` otherwise parses as a YAML mapping.

## Key invariants

| Invariant | Where enforced | Why |
|---|---|---|
| No packet leaves scope | `ScopeGuard.check()` called by every network phase | Legal safety, prevents `/24` accidents |
| No shell interpolation | `Runner.run()` takes argv lists, `shell=False` | Target strings cannot inject commands |
| No unproxied HTTP | `HTTPClient` is the only web entry point | Tor cannot be bypassed by accident |
| Phase failure ≠ engagement failure | `PhaseAgent.run()` try/except | One broken tool must not lose the whole run |
| Findings always carry severity + vector | `Finding.__post_init__`, phase helpers | Report credibility, reproducible scores |
| State survives interruption | `workspace.save_campaign()` in `finally` | `--resume` works from any point |
| Dry-run never executes | `Runner.run()` short-circuits on `dry_run` | Safe rehearsal of full profiles |

## Extension points

**Add a phase**

```python
# hornet/phases/my_phase.py
from ..core import PhaseAgent
from ..models import Phase

class MyAgent(PhaseAgent):
    phase = Phase.ENUMERATION          # reuse an existing phase slot
    key = "03"
    title = "My Checks"
    active = True

    def execute(self) -> None:
        self.finding(
            title="Something notable",
            severity="medium",
            phase=self.phase,
            description="...", remediation="...",
            cvss_score=5.3, tool="my-check",
        )
```

Register it in `orchestrator.AGENT_REGISTRY`.

**Add a tool** — one entry in `tools/registry.py` (binary, category, purpose, install hint), then
call `self.run_tool([...], purpose=...)` from any phase. It inherits Tor, logging and dry-run
automatically.

**Add a playbook** — drop a YAML file in `hornet/playbooks/`; it is discovered at runtime.

**Swap the analyst** — anything exposing `analyse(campaign) -> AnalystResult` works; the CLI and
report generator only depend on that interface.

## Why some features are absent

Weaponised exploits, anti-forensics and implants are intentionally out of scope — see the table
in the README. A red-team framework that a professional can actually use in a client
environment must be predictable, reversible and defensible in a report. That constraint shapes
every phase in this repository.

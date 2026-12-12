# Hornet runbook — the ten phases in practice

This is the operator's companion to the README. It explains what each phase actually does, how
to read its output, and how to hand the result to the blue team. Everything assumes a signed
authorisation and a scope file.

---

## Phase 01 — Reconnaissance

**Goal:** understand the target before touching it.

| Check | Source | Why it matters |
|---|---|---|
| A/AAAA/MX/NS/TXT/SOA/CAA | `dig`, DNS-over-HTTPS fallback | Mail and DNS providers reveal third parties and SPOFs |
| PTR | reverse DNS | Hosting provider, internal naming conventions |
| WHOIS | `whois` | Registrar lock, expiry, corporate ownership |
| Certificate transparency | crt.sh | Every hostname ever certified — dev/staging rarely get retired |
| Subdomains | subfinder → amass → DNS brute force | Attack surface expansion |
| Takeover fingerprint | HTTP body markers | Dangling CNAMEs are free domain control for an attacker |
| Email harvesting | theHarvester | Phishing and username enumeration feedstock |
| HTTP fingerprint | headers, cookies, body signatures | Framework, CDN, WAF, tech stack |
| Wayback | CDX API | Historically exposed paths, parameters worth testing |
| Breach exposure | HaveIBeenPwned domain endpoint | Credential stuffing likelihood |
| SPF/DMARC | TXT records | Direct-domain spoofing resistance |

**Reading the output.** An `info` finding for "N subdomains disclosed" is not a vulnerability —
it is *attack surface*. It becomes a finding when one of those hosts is stale, weak, or
takeable (the takeover check reports that separately, at the correct severity).

**Tor note.** Passive phases (DNS, WHOIS, CT, Wayback) are sensitive to Tor: some resolvers
rate-limit exit nodes. Hornet runs DNS/WHOIS through the system resolver (`through_tor=False`)
and web lookups through Tor. If CT lookups fail, it is usually rate limiting — retry later or
run the phase alone.

---

## Phase 02 — Scanning

**Goal:** know exactly which services are reachable.

```bash
hornet run target --phase scan --i-have-authorization --authorization-ref PO-1
```

- nmap is used when present (`-Pn -sV --open`, plus `banner,http-title,ssl-cert` scripts).
  `tools.nmap_profile: deep` adds `-p- -sC -O` and takes far longer.
- Without nmap/naabu, the built-in connect scan covers ~90 curated ports and never needs root.
- Dangerous-service assessment is the highest-signal part: Redis, MongoDB, Elasticsearch,
  Docker API, memcached, RDP, SMB, Telnet, VNC, MSSQL, MySQL, PostgreSQL, CouchDB, Webmin.
- Banner-to-CVE mapping uses the offline knowledge base, so it works with no internet.

**Interpreting exposure findings.** "Redis exposed" is raised at `critical` because default
Redis has no authentication and offers RCE via module load — but severity assumes default
configuration. Always validate: `redis-cli -h <ip> ping` returning `PONG` without AUTH turns a
version-based guess into confirmed exposure.

**Rate and stealth.** `--profile` does not change scan intensity; use `tools.nmap_profile:
stealth` for `-sS -T2 -f`. Aggressive timing on a production edge will page the SOC.

---

## Phase 03 — Enumeration

**Goal:** extract names, shares, paths and structure.

| Service | Tool | What "good" looks like |
|---|---|---|
| SMB | enum4linux-ng | Users listed unauthenticated + signing not required = relay path |
| LDAP | ldapsearch anonymous bind | namingContexts readable without credentials |
| SNMP | snmpwalk v2c | `public` community accepted = interface/routing disclosure |
| FTP | ftplib | anonymous login accepted |
| HTTP | feroxbuster / ffuf / gobuster | `.git/config`, `.env`, `/actuator/env`, backups at 200 |

**Wordlists.** Hornet prefers `dirb/common.txt` and SecLists if installed, otherwise writes a
curated list of 40 high-signal paths into the workspace. Install wordlists for real engagements:

```bash
sudo apt install -y seclists dirb
```

**False positives.** Soft-404 servers return 200 for everything. Validate every "200" hit
manually; Hornet records the status code and body size in `path-probes.json` so you can
compare lengths.

---

## Phase 04 — Vulnerability Analysis

**Goal:** convert observations into triaged, scored findings.

- **Nuclei** does the heavy lifting when installed. `nuclei -update-templates` first; the
  template repo is the single best ROI in the whole toolchain.
- **Nikto** adds server-level misconfiguration observations — noisy, treat as leads.
- **Built-in checks** are quiet and always available: CORS reflection with credentials, cookie
  flags, security.txt/crossdomain.xml/robots.txt, missing security headers.
- **CVE enrichment** order: CIRCL (fast, keyless) → NVD → offline KB. Results cache for 30 days
  in `~/.hornet/cache/cve/`.
- **Triage** de-duplicates identical title+asset pairs, backfills CVSS from the vector, and
  escalates low-severity template matches that carry a CVE id.

**Severity discipline.** Every finding carries a CVSS 3.1 vector, not just a label. If you
disagree with a score, edit the vector — the report shows it and a reviewer can check the maths.

---

## Phase 05 — Gaining Access

**Goal:** prove exploitability without breaking anything.

Requires **both** `--i-have-authorization` and active exploitation enabled
(`--active`, or `active: true` in a playbook, or `runtime.allow_active_exploitation: true`).

| Class | Payload style | Confirmation signal |
|---|---|---|
| SQLi (error) | `'` in a parameter | DB error string in the response |
| SQLi (boolean) | `' AND '1'='1` vs `'1'='2` | Same status, different body length |
| XSS | `marker"><svg/onload=alert(1)>` | Marker + payload reflected unescaped |
| Traversal | `../../../../etc/passwd`, encoded variants | `root:x:0:0:` in the body |
| Command injection | `;id`, `$(id)`, `%3Bid` | `uid=… gid=…` in the body |
| IDOR | Neighbouring numeric ids | Different record with PII-like fields |
| SSRF | `127.0.0.1`, `169.254.169.254`, `file://` | Metadata markers or canary content |

**Default credentials** are checked with exactly one attempt per pair (4 users × 4 passwords),
throttled, only on services that expose a login (SSH, FTP, MySQL). Captcha/CSRF-protected forms
are skipped and noted.

**Metasploit.** Hornet never fires modules blindly. It writes
`05-access/metasploit-plan.rc` containing `use <module>` + `check` for every mapped CVE:

```bash
msfconsole -q -r engagements/<ws>/05-access/metasploit-plan.rc
```

`check` tells you whether the target is vulnerable without exploiting it. Review the file before
running it — it is generated, not magical.

**When nothing validates.** That is a legitimate, reportable result: "no exploitation path could
be validated with non-destructive probes." It does not mean the system is secure — it means the
tested surface held.

---

## Phase 06 — Privilege Escalation

Runs against the host Hornet is executing on (the audit case), and produces the workflow for
a remote foothold.

Checks: kernel version against known LPE families, `sudo -n -l` for NOPASSWD and GTFOBins-capable
binaries, SUID set in standard paths, `getcap -r` for dangerous capabilities, writable cron
configuration, running high-risk services (docker, libvirt, snapd, rpcbind…).

**Reading it correctly.** A finding here means "a local unprivileged user could reach root on
*this* machine". On a hardened jump host that is expected; on a workstation it is not. Judge
accordingly and state the context in the report.

---

## Phase 07 — Maintaining Access

The honest question this phase answers: *if* an attacker were in, how durable would access be,
and would you see it?

- Inventories every persistence class: systemd units, cron, `authorized_keys`, shell rc files,
  `ld.so.preload`, init scripts.
- Flags entries matching known attacker patterns (`/dev/shm` execution, base64-decode piped to
  shell, reverse-shell one-liners, hidden `/tmp` binaries).
- Pairs each mechanism with a concrete detection rule for the blue team.
- Provides the tunnelling playbook (SSH local/dynamic forward, chisel, Tor→SSH chaining).

It installs nothing. If a client needs an implant-based red team exercise, that is a separate,
explicitly authorised engagement with a licensed C2.

---

## Phase 08 — Covering Tracks

In an authorised engagement, "covering tracks" means **leaving no trace of your own activity**.

- Artefact register: every file, upload and artefact the framework produced.
- Cleanup checklist: shell sessions closed, uploaded tools deleted, config reverted, passwords
  rotated, loot encrypted and transferred.
- Log-integrity review: missing auth/syslog/audit logs and absent auditd are themselves findings
  — they are why an intrusion would go unnoticed.
- Defender timeline: every command with a timestamp, exported to JSON for SIEM correlation.

Hand the timeline to the blue team and ask: *which of these produced an alert?* The gap in the
answer is your next engagement's work.

---

## Phase 09 — Reporting

Automatic. Outputs land in `<workspace>/report/`:

| Format | Use |
|---|---|
| HTML | Client deliverable, printable to PDF from a browser |
| PDF | When weasyprint/chromium/wkhtmltopdf is available |
| MD | Wiki, ticket bodies, pull-request comments |
| JSON | Machine-readable; the `--resume` format |
| CSV | Issue tracker import (`Title`, `Severity`, `CVSS`, `Asset`, `Remediation`) |

Narrative sections come from the configured LLM if available, otherwise from the deterministic
offline analyst — same structure, no network, no invented findings.

Rebuild after edits at any time:

```bash
hornet report build engagements/<ws> --formats html,pdf,md
hornet report serve engagements/<ws> --port 8000   # review in a browser
```

---

## Phase 10 — Remediation

- Buckets every finding into 24h / 7d / 30d / 90d windows.
- Groups by theme (injection, credentials, TLS, SMB, logging…) and attaches concrete controls
  from a curated control map.
- Defines retest criteria and closes the loop: rerun the archived campaign after fixes and
  compare.

**Writing it for humans.** Each item needs an owner and a ticket. "Fix SQLi" is not a
remediation; "replace string-concatenated query in `ProductController.search()` with a
parameterised statement, ticket APP-1421, verified by retest on 2026-02-01" is.

---

## Appendix — scoring reference

| CVSS 3.1 | Severity | Reported as |
|---|---|---|
| 9.0 – 10.0 | Critical | 24 hours |
| 7.0 – 8.9 | High | 7 days |
| 4.0 – 6.9 | Medium | 30 days |
| 0.1 – 3.9 | Low | 90 days |
| 0.0 | Informational | Backlog |

The report's **exposure index** (0–100) is a weighted sum of severity counts
(critical 40, high 15, medium 5, low 1.5), capped at 100. It is a communication device, not a
standardised metric — state that if a client asks.

---

## Operations extras

### Running in parallel (swarm)

```
stage 1  recon + scan          both read the target, neither depends on the other
stage 2  enum + vuln           enum enriches URLs, vuln consumes them
stage 3  exploit               needs URLs and findings
stage 4  privesc/persist/clean independent host audits
stage 5  report + remedy       needs everything before it
```

Anything that would break a dependency order is impossible by construction: stages run
sequentially, only phases inside a stage run concurrently. Use `-w` to cap concurrency (default 4)
— more workers than target diversity just adds rate-limit pain.

With `--backend tmux` each phase gets its own window; the first window is a live status table.
Detach with `Ctrl-b d`, reattach with `tmux attach -t hornet-<name>`.

### Reading the dashboard while a scan runs

The dashboard polls `campaign.json` every 3 s. A phase in flight shows `running`, its findings
stream in as they are written, and the console view shows the audit log line by line. If the
engagement dies, the dashboard keeps showing the last persisted state — it is never the source of
truth, only a viewer.

### Importing the client's scanner output

Ask the client for the **raw export**, not a PDF:

| Product | Where to get it |
|---|---|
| Nessus | Scans → Export → Nessus (.nessus) |
| Qualys VMDR | Reports → Scan Results → XML |
| OpenVAS/GVM | Report → Download → XML |
| Burp | Extender → Export issues → XML |
| Acunetix | Export → XML or JSON |
| InsightVM | Report → Export → XML |

Then reconcile: a finding present in **both** the scanner and manual testing is high-confidence.
A critical that only manual testing found is the report's headline — scanners miss business logic,
access control and chained issues by construction.

### Measuring detection during validation

1. Agree the window and the label with the SOC.
2. Start the listener, build the artefacts, transfer to the in-scope host.
3. Run the labelled beacon.
4. Record: first beacon time, first SOC alert time → **detection latency**.
5. Ask which rule fired. If none fired, that rule becomes the remediation item.
6. `cleanup.sh`, verify, attach output.

The number that matters is step 4. A fast detection with a "medium" finding is a better outcome
than a slow one with a "critical".

---

## Writing the report the client will actually read

The generator does the mechanical work, but three habits separate a report that gets used from
one that gets filed:

**1. Read the executive summary out loud.** If you stumble, the client will too. The report prints
its own Flesch score; below 40 means rewrite, above 70 means you have removed useful detail.

**2. Lead with the consequence, not the mechanism.** "Anyone on the internet can read the customer
cache" beats "Redis 6.0 without requirepass on 0.0.0.0:6379". The mechanism belongs in the
technical section, and it is already there.

**3. Every finding needs a retest step.** If you cannot describe how the client proves the fix
worked, you have not finished the finding. The generator supplies a default per technique; replace
it when you know the environment.

### Bug-bounty-specific habits

- **One finding per submission.** Bundling five issues into one report gets you paid for one.
- **Reproduce it twice from scratch** before submitting, on a clean session, with no cached state.
- **Screenshot the impact, not the payload.** A triager believes "here are 400 customer rows"
  faster than "here is my union select".
- **State the asset exactly as the program lists it** (`*.acme.com` vs `api.acme.com` matters for
  bounty eligibility).
- **Do not submit informational findings to a paid program** unless the program asks for them;
  they dilute your signal-to-noise ratio with the triage team.
- Run `hornet report bounty <workspace> --profile <platform>` and read the generated file
  once more before pasting. It is a draft, not a submission.

---

## Code review, chains and retest in practice

### When to review code

Black-box testing finds what is reachable. Code review finds what is *one parameter away*
from being reachable. Do both when you have repository access:

```bash
hornet run acme.com --code ./repo --i-have-authorization --authorization-ref PO-1
```

Read the results in this order: **secrets → injection sinks → auth logic → dependencies**.
A committed AWS key outranks every other finding in the report, because it is already working
for someone else.

Triage the noise honestly:

- a hit in `tests/` or a fixture is usually fine — add `.hornet-ignore` with the reason
- `verify=False` in a tool that connects to arbitrary client hosts is often deliberate
- `MD5` for a cache key or a stable ID is not a vulnerability; say so and suppress it

### Writing a chain that survives review

A chain is an argument, so it must be defensible line by line:

1. Every step cites a finding by ID. No step is "an attacker could probably…".
2. Assumptions go in their own list, visibly separate from evidence.
3. Name the single cheapest fix that breaks the path. "Fix everything" is not advice.
4. Never re-grade a finding because a chain exists. Report the chain's combined severity in the
   chain section and leave the individual severities alone — otherwise your numbers stop being
   comparable across engagements, and the client's tracker will disagree with your report.

### The retest conversation

Send the baseline at the end of the assessment:

> "These seven checks are read-only and repeatable. Run them yourself after the fixes, or ask
> us to; the output is a table of what changed."

That single sentence converts a retest from a cost into a service the client values, because it
answers the question their board actually asks: *are we safer than last quarter?*

When a retest says **not testable**, do not soften it. "We could not reach the host" is the
truth, and it is more useful than a false green tick. Chase it until it becomes testable —
an unreachable host is either a fixed firewall rule (good, document it) or a broken deployment
(alarming, and worth its own finding).

## Server operations quick reference

```bash
# status and logs
systemctl status hornet-dashboard
journalctl -u hornet-dashboard -n 100

# nightly backup + verification (also in cron)
hornet backup create -o /opt/hornet/backups --full
hornet backup verify /opt/hornet/backups/hornet-backup-*.tar.gz

# before an upgrade
hornet backup create -o /tmp --full
sudo ./deploy/install-server.sh                    # idempotent, keeps config
hornet doctor

# after an incident on the server itself
hornet backup list <archive>     # what did we have?
hornet backup restore <archive> --to /srv/recovery --only config,workspaces
```

Never restore with `--overwrite` on a live host unless you have already copied the current
state somewhere else. The default keeps existing files precisely so that "recover" never
means "replace the evidence".

---

## Running unattended at scale

### The first rule: pace per host, not per run

A hundred targets on a schedule will trip WAFs if you let the queue run flat out. The token
bucket exists so that does not happen by accident:

```yaml
runtime:
  burst: 60              # how many requests a host can absorb back-to-back
  rate_limit: 0.15       # sustained seconds between requests per client
```

Start conservative. A host that returns `429` is telling you it noticed, and the client will
ask about it. The HTTP client honours `Retry-After` and backs off exponentially per host;
`hornet queue list` shows any host currently cooling down.

### Resuming honestly

```bash
hornet queue run --limit 50     # stop after 50 jobs
# … something dies, or you stop it …
hornet queue list --state running
hornet queue run                # the dead worker's job is requeued and finished
```

A job that claims to be running while its worker is gone is the classic bug in this kind of
tool. Two checks catch it: the heartbeat timestamp and the worker PID, both in the job file.

### When a job exhausts its retries

It lands in `failed` with the last error and every attempt noted. Do not delete it — read the
error first:

- `TorError` → the circuit died mid-run; retry with `--no-tor` or restart Tor
- `ScopeViolation` → the target drifted out of the allowlist; that is a scope conversation
- `AuthorizationError` → the engagement reference is missing; that is a paperwork conversation

`hornet queue retry <id>` puts it back.

### Reading the ATT&CK gap after a batch

Run the batch, then look at coverage per engagement. Patterns show up fast:

- **Persistence blind everywhere** → you are not testing persistence at all; either scope it
  in, or say so plainly in every report
- **Credential Access partial but never tested** → you are finding credentials without using
  them; that is defensible, but the client should hear the distinction
- **Lateral Movement blind** → normal for an external assessment, and worth stating so nobody
  reads the empty tactic as a pass

The number that matters is not the score. It is the sentence the client can repeat to their
board: *"we covered seven of twelve applicable tactics, and here is what we did not look at."*

## Access control, business logic and SSO: the manual half

Steps 1–9 run automatically. This chapter is the part that needs a human deciding what "correct"
means — and it is where the highest-value findings live, because they are invisible to scanners.

### Before you test authorisation

You need, in writing:

- one account per role that exists in the product (a member, an admin, a support user, a user
  from a *second tenant* if it is multi-tenant);
- the record identifier each account legitimately owns — an invoice number, a project id, a
  document id — because IDOR can only be proven by substitution;
- the client's statement of which endpoints *require* which role. Without it, a broken role check
  is indistinguishable from a deliberately public page.

Write both files before touching the target:

```bash
cat > endpoints.txt <<'EOF'
https://portal.acme.example/api/invoices/4112
https://portal.acme.example/api/invoices/4408
https://portal.acme.example/admin/users            min_role=admin
EOF
```

### Reading the matrix

| Result | What it means | What to do |
|---|---|---|
| `horizontal` | bob read alice's exact record | reproduce once by hand, screenshot, raise as high |
| `vertical` + declared policy | a user read the admin payload | high; this is the finding that usually gets fixed fastest |
| `vertical` at *medium* | an admin-looking path serves a user, but no policy was stated | verify with the client before writing it up — it may be intentional |
| `anonymous-access` | no credentials at all read a user's record | critical; stop and notify the client the same day |
| empty matrix | access control held | say so explicitly in the report — a clean result is a deliverable |

If the tool reports nothing, do not conclude "no bugs". Verify the test actually had teeth: check
that `/api/me` returned 401 to the anonymous identity, and that each identity's `object` was
non-empty. A matrix built from three identities with no object ids proves nothing about IDOR, and
the tool says so in its notes.

### Running the business-logic checklists

Do this in a browser with an intercepting proxy open, not from the terminal alone — the point is
to see what the interface does *and* what the request allows.

1. `hornet logic list` and pick the playbooks that match the client's business.
2. Work a step at a time. For each, do what the `how` field says, compare against `expect`, then
   record `pass`, `fails`, `n/a` or `blocked`.
3. When a step fails, write the note as if for a developer who was not there: *"quantity=-1
   accepted; order total became -€42.00"* beats *"bug"*.
4. `blocked` is not a failure — use it when the environment cannot exercise the check (no
   staging merchant, export queue disabled) and say why. It appears in the report's coverage
   paragraph.

Findings produced here are written in the client's language of consequence (money, customers,
regulatory exposure), because that is the argument that gets them scheduled.

### Reviewing SSO without breaking production

Never fire exploit payloads at a live IdP. Capture artefacts instead:

1. Sign in to the application through the browser with the proxy recording.
2. Save the SAML POST body (or the redirect URL) to a file — the decoder accepts all three
   encodings.
3. Export the IdP metadata XML and the client registration JSON from the admin console.
4. Run `hornet sso review` with those files.
5. For each `unknown` verdict, decide with the client whether an active probe is in scope (e.g.
   changing `redirect_uri` by one character). If it is not, the report says *verify*, not *pass*.

The findings that matter most in practice: a signature that covers the `Response` but not the
`Assertion` (authentication bypass for any account), a missing `state` (login CSRF), and PKCE
absence on a public client (code interception on a mobile device).

### Handover wording

The three waves' sections read as a sequence the client can follow:

> Access control was tested by requesting every endpoint as every role, including object
> substitution, and held — except for two endpoints listed in §5c. Business logic was tested
> manually against four playbooks (§5d); three checks failed and two could not be exercised in
> staging. Federation configuration (§5e) has two proven defects and four controls that require an
> active probe, which we recommend scoping into the retest.

That paragraph is defensible because every claim in it is backed by a recorded artefact.

## Tokens and web probes: turning a suspicion into a finding

### Reading a JWT before you trust anything else

Capture one token from a normal session, then:

```bash
hornet token review --header "$(grep -i '^authorization' capture/request.txt)" \
  --cookie "$(grep -i '^set-cookie' capture/response.txt)"
```

The output separates three things that are easy to conflate:

| Verdict | Meaning | What to do |
|---|---|---|
| `fails` | proven from the artefact — a recoverable secret, `alg: none`, a `jku` header | raise it, and replay the forged token to show the impact |
| `verify` | cannot be settled from the token alone | test it: replay the forged token through `hornet authz` with two identities |
| `pass` | the control holds | say so in the report; a clean result is a deliverable |

If the secret is recovered, do **not** paste the forged token into the report. Describe the
consequence in one sentence and keep the artefact in the engagement workspace, because a forged
admin token for a live client is a credential, not evidence.

The realistic path to a secret is the client's own wordlist: repository names, project codes,
years, environment prefixes (`acme-portal-2024`, `staging-jwt-key`). Pass it with
`--wordlist`; the built-in list only covers public tutorial values.

### Running the web probes on a fresh engagement

The vulnerability phase runs them automatically over discovered parameters; run them by hand when
you want control:

```bash
hornet probe urls.txt --probes sqli,xss,redirect
hornet probe urls.txt --ssrf-canary https://canary.you.example/ssrf
```

Rules of engagement that keep this defensible:

- **Read-only.** No POST, no time-based payloads, no file writes. If a check needs a write, it is
  not in this suite and belongs in a scoped, client-approved test.
- **Respect an unstable baseline.** If two identical control requests differ, the page is
  dynamic; the probe reports `skipped` instead of inventing a differential.
- **Suspect is not confirmed.** A database error means "look here", not "this is a finding". Open
  it in a proxy, replay it, and only then write it up.
- **Clean is evidence.** Record that a parameter rejected every payload — it is what lets the
  report say the class was tested rather than assumed.

### A worked escalation (token + authorisation)

This is the sequence that produces the most convincing finding in a modern app:

1. `hornet token review` recovers the HMAC secret and re-signs a token with `role: admin`.
2. `hornet authz endpoints.txt --identity 'forged:admin:Authorization=Bearer <forged>' …`
   requests an admin endpoint with the forged token.
3. If the endpoint returns the admin payload to a *non-admin* request, the chain is complete:
   a weak secret becomes privilege escalation, proven end to end in two commands.
4. The report carries both sections (§05f and §05c) and the chain engine links them.

Keep the forged token out of the deliverable, and rotate the secret with the client the same day
you demonstrate it.

## Proving reachability, and reporting delivery over time

### Proving that a parameter really fetches

A "possible SSRF" in a report is a question. `hornet reach` answers it with a fact:

```bash
hornet reach engagements/acme-20260112-101500 --kind ssrf --wait 120
hornet reach engagements/acme-20260112-101500 --finding RS-1A2B3C4D --kind xxe \
  --public-base https://canary.you.example/ --host all
```

What to do with each outcome:

| Outcome | What it means for the report | What it does **not** mean |
|---|---|---|
| `proven` | paste the source IP, the delay and the requested path — that is reproducible evidence | — |
| `inconclusive` | say the class was tested and the proof did not fire; it stays an **info** finding | it does not mean the code is safe |
| `failed` | the canary never reached the target: fix the delivery, then retest | it is not a negative result |

Operational notes that save a wasted afternoon:

- Bind `--host all` when the target is on another host, and check the listening port from the
  target's own network *before* blaming the application.
- Use `--public-base` when the listener sits behind a NAT or a tunnel. The base URL is what gets
  delivered; the listener only has to receive.
- Outbound egress is often blocked for exactly the ports that matter. An `inconclusive` XXE on a
  hardened segment is a network control doing its job — say so rather than upgrading the finding.
- Never treat an echoed payload as a callback. If the response contains the canary URL, that is a
  reflection and the tool records it as context only.

### Reporting the trend across months

```bash
hornet regress engagements/acme-20260112-101500 --label month-1
# …two weeks of remediation…
hornet run https://portal.acme.example --authorization-ref PO-2024-771 --workspace engagements/acme-month2
hornet regress engagements/acme-month2 --label month-2
```

The run records its snapshot automatically, so the second command already has something to compare
against. Read the headline first, then the table:

- **"no longer reproducible"** — the check stopped reproducing. Confirm with `hornet retest` before
  telling the client the bug is gone; a WAF rule and a code fix look identical from outside.
- **`regressed`** — a finding the client reported fixed has reappeared. This is the number that
  matters in a monthly review, and it is worth a call, not an email.
- **risk score moved from X to Y** — weighted by severity, so a new critical is visible even when
  the finding count is flat.

Write the trend into the deliverable: `report build` puts it in §5h, and a client who sees the
score move downward renews the engagement.

### Scaffolding when the client has an unusual product

```bash
hornet playbook new "Marketplace Escrow" --dir playbooks --phases recon,vuln,report
hornet playbook validate playbooks
hornet logic new "Escrow Release" --dir playbooks/logic
```

Both commands self-check by loading what they wrote and deleting it if it does not load. Fill in
the `how`/`expect` fields before sending the playbook to anyone: a checklist step that does not
say how to test it is a wish, not a control.

<div align="center">

# Hornet

**Multi-agent red team operations framework — recon to report in one pipeline.**

**زنبور سرخ — the Red Hornet.** Anonymised by Tor · Ten-phase lifecycle · Premium client
deliverables · Proof over guesswork

`Python 3.9+` · `Kali / Debian / Ubuntu` · `MIT licensed`
`parallel swarm` · `browser dashboard` · `offline local model` · `commercial scanner import`
`authorisation matrix` · `business-logic playbooks` · `SSO/token review` · `built-in web probes`

</div>

---

> **Think like a hacker, protect like a pro.**
> Hornet is built for **authorised** security testing. Every active action is gated behind
> an explicit authorisation flag *and* a scope check. Read [SECURITY.md](SECURITY.md) before
> your first run — testing systems you do not own is a criminal offence in most jurisdictions.

---

## What it is

Hornet is a red-team framework that turns the ten-phase kill chain into one orchestrated
pipeline with a shared evidence store. Each phase is an isolated *agent*: it can fail without
killing the engagement, it writes findings with real CVSS vectors, and it feeds the next phase
through a structured campaign object.

```
target ──► 01 Recon ──► 02 Scan ──► 03 Enum ──► 04 Vuln ──► 05 Access
                                                              │
            10 Remedy ◄── 09 Report ◄── 08 Cleanup ◄── 07 Persist ◄── 06 Privesc
                                                              │
                                        engagements/<target>-<stamp>/ ──► HTML · PDF · MD · JSON · CSV
```

Everything is offline-first: the CVE knowledge base, the analyst, and the report generator all
work with no network access. When Tor is available, **every** outbound request goes through it.

### The ten phases

| # | Phase | Agent capabilities |
|---|-------|--------------------|
| 01 | **Reconnaissance** | DNS records, PTR, WHOIS, certificate transparency, subdomains (subfinder/amass/brute), email harvesting, HTTP fingerprinting, Wayback, breach exposure, SPF/DMARC posture, subdomain-takeover fingerprinting |
| 02 | **Scanning** | nmap / naabu / rustscan / built-in TCP connect, service & banner detection, dangerous-service assessment (Redis, Mongo, Docker API, RDP, SMB…), WAF detection, TLS version & certificate checks |
| 03 | **Enumeration** | SMB (enum4linux-ng, signing check), LDAP anonymous bind, SNMP community strings, anonymous FTP, web content discovery (feroxbuster/ffuf/gobuster), curated secret-path probes, vhost discovery |
| 04 | **Vulnerability Analysis** | Nuclei templates, Nikto, CORS misconfiguration, cookie flags, security.txt/crossdomain/robots, CVE enrichment (CIRCL → NVD → offline KB), severity de-duplication |
| 05 | **Gaining Access** | Non-destructive validation of SQLi (error + boolean), reflected XSS, path traversal, command injection, IDOR, SSRF; single-shot default-credential checks; Metasploit `check`-only resource file generation |
| 06 | **Privilege Escalation** | Local host audit: kernel exposure, `sudo -l` rules (NOPASSWD, GTFOBins), SUID set, capabilities, writable cron, risky services + foothold escalation workflow |
| 07 | **Maintaining Access** | Persistence-surface inventory, suspicious-entry detection, detection mapping per mechanism, tunnelling playbook (no implants installed) |
| 08 | **Covering Tracks** | Artefact register, cleanup checklist, log-integrity gaps, full engagement timeline for SIEM correlation |
| 09 | **Reporting** | Premium single-file HTML, PDF, Markdown, JSON, CSV |
| 10 | **Remediation** | Prioritised 24h/7d/30d/90d roadmap, control mapping per theme, retest criteria |

---

## Install

### Quick start (Kali / Debian / Ubuntu)

```bash
git clone https://github.com/alireza-bokharaei/red-team-ai.git
cd red-team-ai

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .            # core: requests, PySocks, rich, jinja2, PyYAML, typer
hornet doctor            # verify the environment
```

That is the whole install. **Every external security tool is optional** — Hornet degrades
gracefully to its built-in Python implementations and tells you exactly what is missing.

### Optional extras

```bash
pip install -e ".[pdf]"     # PDF export (weasyprint; needs libpango — see below)
pip install -e ".[ai]"      # native OpenAI SDK (not required; plain HTTP is used otherwise)
pip install -e ".[dev]"     # pytest + ruff
```

PDF export needs system libraries (WeasyPrint does not ship them):

```bash
sudo apt install -y libpango-1.0-0 libpangocairo-1.0-0 libcairo2 libgdk-pixbuf-2.0-0
```

No pango? Any of `chromium`, `chromium-browser` or `wkhtmltopdf` is used automatically.
No PDF engine at all? HTML/MD/JSON/CSV are still produced — the report is designed to print
cleanly from a browser (`Ctrl-P` → *Save as PDF*).

### Tor

```bash
sudo apt install -y tor torsocks proxychains4
hornet tor start          # isolated instance with its own DataDirectory + ControlPort
hornet tor check          # verifies IsTor=true and that the exit IP ≠ your clearnet IP
```

Hornet does **not** rely on `service tor start` or root-owned state: it writes its own
`torrc`, runs Tor as your user, and talks to the control port with a built-in protocol client
(no `stem` dependency).

### Full tool arsenal (optional)

```bash
hornet tools install-plan            # grouped by package, ready to copy/paste
hornet tools install-plan --shell > install.sh   # review, then run
hornet tools list --missing          # what is absent right now
```

### See it before you run it

```bash
python examples/demo_report.py     # synthetic data, zero network traffic
open examples/demo-report.html
```

The generated files in `examples/` are a full sample deliverable — cover, gauge, findings,
attack chains, roadmap, detection guidance and appendix.

---

## Running on a server

Kali is the workstation; production is usually a jump host or a VPS. Both paths are supported
and neither requires Kali.

**systemd install (Debian/Ubuntu, root):**

```bash
sudo ./deploy/install-server.sh                # /opt/hornet + service, not started
sudo ./deploy/install-server.sh --prefix ~/rs  # per-user, no root, no service
```

It creates a dedicated `hornet` account, an isolated virtualenv, `/opt/hornet/etc`
(config, mode 640) and `/opt/hornet/workspaces` (evidence). The systemd unit runs with
`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome` and a 1 GB memory cap, and it serves
the dashboard and nothing else. It never opens a port, never enables Tor, and never starts an
engagement.

**Docker:**

```bash
docker build -f deploy/Dockerfile -t hornet:2 .
docker compose -f deploy/docker-compose.yml up -d
```

Two-stage build, unprivileged uid 10001, `read_only` root filesystem with a tmpfs `/tmp`,
`cap_drop: ALL`, published on **127.0.0.1 only**, health check on `/api/health`. State lives in
volumes, so a rebuild never touches evidence.

**Reaching the dashboard safely** — pick one:

```bash
ssh -L 8787:127.0.0.1:8787 you@server        # tunnel (simplest)
# or nginx/Caddy in front with TLS + basic auth, proxying to 127.0.0.1:8787
```

Server defaults differ from workstation defaults on purpose: Tor **off** (server traffic is
usually expected on a known IP), dashboard on **127.0.0.1**, and shell in the validation
channel **disabled**.

## Full backup and restore

An engagement host is code + environment + config + toolchain + workspaces. Losing one means
losing the engagement, so one command captures all of it:

```bash
hornet backup create --full                    # everything, credentials redacted
hornet backup create -o /backups --no-workspaces   # config + toolchain only
hornet backup list  /backups/hornet-backup-*.tar.gz
hornet backup verify /backups/hornet-backup-*.tar.gz
hornet backup restore /backups/hornet-backup-*.tar.gz --to /opt/hornet
```

The archive contains:

| Path | Contents |
|---|---|
| `manifest.json` | host, Python, platform, versions, SHA-256 of every member, what was included |
| `source/` | the application itself (`--full`) so restore works without git |
| `python/` | `pip freeze`, for an identical environment |
| `config/` | configuration, **credentials redacted by default** |
| `tools/` | detected tool versions + a replayable `install-tools.sh` |
| `workspaces/` | campaigns, reports, logs, evidence |

Four decisions worth knowing:

- **`verify` re-hashes everything** and names the corrupted member. A backup you cannot check
  is a rumour.
- **Secrets are redacted unless `--with-secrets`.** Backups get copied to laptops and object
  storage; an API key inside one has leaked. `--with-secrets` is for an encrypted destination.
- **Restore never overwrites.** Existing files are kept (and reported), so restoring onto a
  live host cannot destroy the evidence you were recovering. `--overwrite` is explicit.
- **Extraction is path-traversal guarded.** A malicious archive cannot write outside `--to`.

## Code, chains and retest

Three additions that turn a findings list into a programme.

### Static review of the client's code

```bash
hornet code ./client-repo                  # → file:line, why, and the fix
hornet run acme.com --code ./client-repo --i-have-authorization \
    --authorization-ref PO-1                  # findings join the same report
```

23 rules across secrets (AWS keys, private keys, API tokens, JWT secrets), dangerous code
(shell=True, pickle, string-built SQL, verify=False, MD5, `random` for tokens, innerHTML),
and infrastructure (root containers, `0.0.0.0/0` security groups, public buckets, privileged
pods, `:latest` tags), plus end-of-life dependency detection in requirements/npm/go manifests.

Every hit names `file:line` and, where it is mechanical, the replacement line. Secrets are
**redacted in the output** — enough to find them, not enough to use them. False positives are
suppressed the way developers expect: `# nosec`, or a `.hornet-ignore` entry
(`rule path[:line]`, with a reason).

### Attack chains — the argument that gets budget

A findings table is a database; a chain is a story. `hornet/intel/chains.py` joins
capabilities (`injection` + `datastore_access`, `browser_trust` + `session`, `exposure` +
`credential`) into concrete paths:

```bash
hornet chains engagements/acme-20260112-101500
```

Each chain names the finding behind **every step**, states its **assumptions** separately from
its evidence, and points at the single fix that breaks it. A chain never changes a finding's
severity, so your numbers stay comparable across engagements. Chains only fire when the
findings are related — same host or same registrable domain — because a coincidence is not a
path.

### Retest — prove the fix, then hand over the proof

```bash
hornet retest engagements/acme-20260112-101500 --baseline   # record the current state
# … client fixes things …
hornet retest engagements/acme-20260112-101500              # diff, and write the report
```

Each finding gets a **read-only check** (header, CORS, port, TLS version, banner) that can be
run twice and compared. Outcomes are `fixed`, `still vulnerable`, `regressed`,
`partially fixed`, `not testable`, `needs manual check`.

Two decisions that keep it honest:

- A finding that cannot be automated is marked **manual**, never "assumed fixed".
- An unreachable host is **not testable**, not fixed. A port that no longer answers only
  counts as a fix when it answered at baseline.

`report build` picks up the latest run automatically and adds a **Retest Results** section with
the before/after evidence.

## Authorisation testing — the bug scanners miss

Broken access control is the #1 entry in the OWASP Top 10 and the class most often *missed*,
because it looks like normal traffic. `hornet authz` requests the same object as every
identity in scope and raises a finding only when it can prove one account received another's
data.

```bash
# One identity per line, plus the record each one owns:
cat > identities.txt <<'EOF'
# name:role:credential   (the tool adds an anonymous identity automatically)
alice:user:Authorization=Bearer eyJhbGciOi...
bob:user:Authorization=Bearer eyJhbGciOi...
svc-admin:admin:Authorization=Bearer eyJhbGciOi...
EOF

# Endpoints, with the policy the client says should apply:
cat > endpoints.txt <<'EOF'
https://portal.example/api/invoices/4112
https://portal.example/api/invoices/4408
https://portal.example/admin/users            min_role=admin
EOF

hornet authz endpoints.txt \
  --identity 'alice:user:Authorization=Bearer …' \
  --identity 'bob:user:Authorization=Bearer …' \
  --object alice=4112 --object bob=4408 \
  --workspace engagements/acme-20260112-101500
```

What makes the result trustworthy is what it refuses to report:

| Proof required | Why |
|---|---|
| **Identical response bytes** (a content digest), never a matching status code or page shape | a public page and a protected one share a shape constantly |
| **Object substitution** — bob asks for alice's id | the owner fetching their own record is authorised by definition, so a single URL compared across accounts can never prove IDOR |
| **The endpoint must serve per-object data** — two ids must return *different* content | otherwise a numeric path segment turns a public page into a fake finding |
| **A declared `min_role` for a high vertical finding** | a privileged-looking path with no stated policy is reported at *medium* as a review item, not asserted as a bug |

Default is read-only: only `GET`/`HEAD`/`OPTIONS` unless you pass `--allow-write` after agreeing
state-changing tests with the client. The report gains an **Authorisation Matrix** (§05c): the
endpoint × identity grid, plus the findings with the identity pair and content digest as evidence.

## Business logic — the bugs no scanner can find

"The discount can be applied twice" is indistinguishable from normal use without knowing what the
business intended. Four playbooks ship with the tool, each a terminal checklist whose failing
steps become report findings with severity, impact and remediation already written.

```bash
hornet logic list                      # 4 playbooks, 24 checks
hornet logic run ecommerce-pricing     # interactive: verdict per step
hornet logic run all --answers "negative-quantity=fails:total reversed,coupon-reuse=pass,…" \
  --workspace engagements/acme-20260112-101500
```

| Playbook | What it hunts |
|---|---|
| `ecommerce-pricing` | negative quantity, price tampering, coupon reuse/stacking, cart race, refund abuse |
| `account-recovery` | reset token ownership/reuse/expiry, host-header poisoning, email change, invite escalation |
| `tenant-isolation` | object enumeration, tenant header swap, export leaks, webhook replay, job cross-read, skipped approvals |
| `financial-limits` | limit bypass by race, client-supplied limits, negative transfers, currency confusion, retry double-spend, free-tier abuse |

Every step is recorded as *pass*, *fails*, *n/a* or *blocked*. Blocked is a first-class outcome:
the report lists exactly what could not be exercised and why, because a report that silently omits
untested checks overstates the engagement. Add your own playbook by dropping a YAML file in
`hornet/logic/playbooks/` — the schema is validated on load.

## SSO review — SAML, OAuth 2.0, OIDC

Federation is the highest-leverage target in a modern estate: break it once and you inherit every
application that trusts the IdP. `hornet sso review` reads what the operator can legitimately
capture and reports each defect against the norm it violates.

```bash
hornet sso review \
  --saml-response trace/saml-post.txt \
  --saml-metadata idp-metadata.xml \
  --authorize-url "$(grep -m1 Location trace/302.txt | cut -d' ' -f2)" \
  --client-registration client.json \
  --workspace engagements/acme-20260112-101500
```

Every argument accepts a file path or the literal value, so you can paste straight from a proxy.

| Covered | Examples |
|---|---|
| SAML | signature not covering the assertion, unsigned assertions, missing audience/recipient, replay protection, unexpected XML signature transforms |
| OAuth 2.0 | wildcard/exact `redirect_uri`, PKCE required and S256-only, `state` presence, implicit flow, refresh rotation |
| OIDC | `nonce` binding when `scope` includes `openid` |
| SSO edge | `WantAssertionsSigned`, exposed signing certificates, secrets in a supplied config, disabled PKCE, device grant |

Artefacts are decoded in all three real encodings — plain XML, base64 (POST binding) and
base64+raw-deflate (redirect binding). A control the artefacts cannot settle is reported as
**verify**, never as a pass, so absence of evidence is never mistaken for a clean result.

## Token review — what a token proves, and what it allows

```bash
hornet token review --token eyJhbGciOi... --workspace engagements/acme-20260112-101500
hornet token review --header "$(grep -i authorization trace/request.txt)" \
  --cookie "$(grep -i set-cookie trace/response.txt)" --wordlist project-secrets.txt
```

The crack is **offline**: candidate secrets are hashed against the token you already hold, exactly
like auditing a password hash. When one matches, the tool re-signs the token with a changed claim
and shows that the forgery validates — so "weak secret" is a demonstrated authentication bypass,
not an opinion. A negative result is reported as *not recovered from this dictionary*, never as
"the secret is strong".

| Checked | Why it matters |
|---|---|
| `alg: none`, unknown algorithms | full authentication bypass |
| `jku` / `x5u` / `jwk` headers | the token supplies its own verification key |
| `kid` with path or query syntax | key-file selection, i.e. attacker-chosen signing key |
| recoverable HMAC secret | forged tokens for any user, any role |
| missing / multi-week `exp` | a stolen token never expires |
| no `jti`/`sid` | logout cannot revoke a stolen session |
| missing `aud` | a token for a weaker internal service replays here |
| PII in a readable payload | tokens leak into logs, referrers and browser history |
| cookie flags | a single XSS becomes session theft |

## Active web probes — proof, not signature matching

A bare Hornet install has no Nuclei or Nikto, and it should still find the common web classes.
`hornet vuln_analysis` runs this suite automatically over every parameterised URL recon found,
and `hornet probe` runs it on demand:

```bash
hornet probe urls.txt                    # sqli,xss,traversal,redirect,ssrf
hornet probe 'https://shop.example/p?cat=books' --probes sqli,xss
hornet probe urls.txt --ssrf-canary https://your-canary.example/ssrf
```

| Probe | What counts as proof |
|---|---|
| **SQL injection** | a true-condition and false-condition payload produce *stable, different* responses, twice, while control requests are byte-identical. The payload's own echo is excluded from the comparison, so a page that prints your input back is never misreported. A database error alone is *suspected* (medium), never confirmed. |
| **XSS** | the exact payload appears **unescaped** in HTML, attribute, title or JS context. An escaped reflection is reported as *rejected*, not as a finding. |
| **Path traversal** | the response contains `root:x:0:0:` or an INI signature — i.e. a file was actually read. |
| **Open redirect** | the canary host appears in the `Location` header. |
| **SSRF** | only attempted with `--ssrf-canary`, because without a destination you control the check can only guess. |

Every probe is read-only, honours the scope guard and Tor routing through the shared HTTP client,
and refuses to compare against a page whose baseline is not stable (dynamic counters, ads).

## Reachability proof — a canary, not a guess

A finding that says "this parameter looks like it fetches a URL" is a hypothesis. `hornet reach`
turns it into something a client can act on: it starts a listener, hands the target a unique
URL, and waits to see the request actually arrive.

```bash
hornet reach engagements/acme-20260112-101500                 # every SSRF-capable finding
hornet reach engagements/acme-20260112-101500 --finding RS-1A2B3C4D --kind xxe --wait 120
hornet reach campaign.json --public-base https://canary.your-domain.example --host 0.0.0.0
```

| State | Means |
|---|---|
| `proven` | the listener received a request carrying the unique label. This is an **observed fetch**. |
| `inconclusive` | nothing arrived. Recorded as an **info** finding, not a vulnerability and not a fix. |
| `failed` | the canary could not be delivered (the probe errored or the parameter was rejected). |

The rule that makes this worth doing: a label echoed back in a response body is a **reflection**,
and reflections are not proof. Only a callback counts. A canary served by a public tunnel is also
checked against its own host, so opening your own tunnel URL in a browser cannot fake a result.

Each attempt lands in §5i of the report with the source address, the delay and the path that was
requested — the evidence a triage team needs to reproduce it.

## Delivery trend — what changed since last month

A red-team engagement that ends as a static PDF gets forgotten. `hornet regress` keeps a history
of every run in the workspace and reports the difference in a form a client can act on:

```bash
hornet regress engagements/acme-20260112-101500                 # record + diff
hornet regress engagements/acme-20260112-101500 --label month-2
hornet regress engagements/acme-20260112-101500 --since month-2  # compare, don't re-record
```

Every run records a snapshot automatically (never during `--dry-run`), so the comparison is
already there the next time. Each change is classified as `new`, `regressed` (a finding that was
reported fixed has come back), `worsened`, `improved`, `fixed` or `unchanged`, and the risk score
is carried across so "are we getting safer?" has a number behind it.

Two honesty rules hold here as well:

- **"no longer reproducible" is not "fixed".** The evidence stopped reproducing; whether the code
  changed is a question for the retest, and the wording says exactly that.
- a snapshot is identified by a normalised `title|asset` key, stable across rewordings and
  versions, so an old history is never re-read as a page of brand-new findings.

`report build` renders this as **§5h Delivery Trend**: the headline, the before/after risk score
and a table of everything that moved.

## Scaffolding a new playbook

Writing a playbook by hand means remembering the schema; `hornet playbook new` writes a valid one
and `validate` proves it loads:

```bash
hornet playbook new "Retail Loyalty Program" --dir playbooks --phases recon,vuln,report
hornet playbook validate playbooks                 # every file, or one path
hornet logic new "Loyalty Points" --dir playbooks/logic
```

Both scaffolders self-validate through the same loaders the engine uses and **delete the file if
it does not load** — a broken template never reaches a real engagement. User text is quoted on the
way in, so a title containing a colon cannot corrupt the YAML.

## ATT&CK coverage — measured, not claimed

```bash
hornet attack engagements/acme-20260112-101500
```

Fourteen tactics, scored on what this engagement actually exercised against this target:

| Status | Meaning |
|---|---|
| `tested` | a phase ran *and* a finding proves a technique in this tactic |
| `partial` | a phase exercised it and it held — coverage exists, no finding proves it |
| `blind` | nothing touched it. **A gap in the assessment, not a clean result** |
| `not-applicable` | out of scope for a network assessment (e.g. resource development) |

The report shows this as a heat map plus a line the client can act on: *"5 tactics were not
exercised by this engagement: Persistence, Privilege Escalation, Defense Evasion, Command and
Control, Exfiltration. If that coverage matters, say so in the next scope — an untested tactic
is an unknown, not a pass."*

The technique catalogue is ~40 curated techniques a network assessment can actually observe,
each mapped to detection and control, rather than a claim of full coverage over 600.

## Unattended runs: durable queue with per-host pacing

The swarm is in-memory. `hornet queue` is the durable version — the plan lives on disk, so
a Ctrl-C, a dropped SSH session or an OOM kill costs you one phase, not the campaign.

```bash
hornet queue add acme.com beta.com --profile standard --priority 10
hornet queue add --file targets.txt -p quick
hornet queue run --i-have-authorization --limit 20
hornet queue list
hornet queue retry <job-id> | cancel <job-id> | prune --keep 100
```

| Guarantee | How |
|---|---|
| **Resume after a crash** | every state change is an atomic `os.replace` of a job file; a `running` job whose worker heartbeat expired (or whose PID is dead) is requeued automatically |
| **No job lost** | a failure retries up to `max_retries`, then lands in `failed` and is reported — never silently dropped |
| **Per-host pacing** | a token bucket per host, persisted in `.pacing.json`, so resuming does not re-hammer a host that just rate-limited you |
| **Adaptive backoff** | the HTTP client learns from `429`/`503` (honouring `Retry-After`), backs off exponentially per host, and forgives on a clean response |
| **One failing job doesn't stop the run** | each job is isolated; the queue keeps draining and reports a tally |

Tuning lives in config:

```yaml
runtime:
  burst: 60               # token bucket capacity per host
  rate_limit: 0.0         # seconds between requests (per client)
  max_retries: 3
  heartbeat_timeout: 300  # seconds before a dead worker's job is requeued
```

## Reports people actually read

The output is written, not dumped. Every finding is rendered through a humanising layer
(`hornet/report/voice.py`) that answers the same five questions in the same order, so a
fifty-finding report reads like one document:

| Section | What the client gets |
|---|---|
| What this means | one sentence: act now, this sprint, or schedule it |
| What we found | plain English, no tool names in the sentence |
| What an attacker gains | the consequence, not the CVSS string |
| How to fix it | numbered actions, one per line |
| How to prove it is fixed | a retest recipe they can hand to an engineer |
| What monitoring should show | the detection idea for the blue team |

Above the findings sits an **"If you read nothing else"** panel linking to the three issues that
matter, then a three-paragraph executive summary, then a remediation table with real effort
estimates and a likely owner per item.

Quality is enforced, not hoped for. The same module contains a style gate (`voice.lint`) that
rejects sales language ("leverage", "robust", "cutting-edge"), hedging ("it should be noted"),
45-word sentences, and exclamation marks. A Flesch reading-ease score is printed in the report
itself; the demo report scores *plain English* (50.3), which is the target band. Tests fail if a
generated narrative trips the gate.

Example, from a real finding:

> **What an attacker gains.** These services were built to trust the local machine, so they have
> no concept of an untrusted caller. An attacker reads everything in them, and often writes.
> Complete control of the affected system is likely, including the data on it and any
> credentials stored nearby.

## Bug-bounty submissions

Bounty work is a different document, so it gets its own generator
(`hornet/report/bugbounty.py`). It optimises for a triager who has ten minutes and two hundred
reports in the queue:

```bash
hornet report bounty engagements/acme-20260112-101500 --profile hackerone
hornet run acme.com --bounty auto ...        # written during the run
```

| Profile | Extras it adds |
|---|---|
| `hackerone` | weakness (CWE), CVSS vector, references |
| `bugcrowd` | VRT category, description-first framing |
| `intigriti`, `yeswehack` | summary/description variants |
| `generic` | works for private programs and email |
| `auto` | picks a profile from the campaign name |

Each finding becomes its own file (`critical-unauthenticated-redis-exposed-to-the-internet.md`)
with **Summary → Steps to reproduce → Proof of concept → Impact → Remediation → References**, plus
`all-findings-<profile>.md` and `manifest-<profile>.json` for automation.

Details that triagers care about, handled automatically:

- the asset is an absolute, clickable URL — never "the API"
- non-web services say *"Connect to the Redis instance on 203.0.113.24:6379"* instead of the
  nonsense "Browse to :6379"
- the proof of concept is a fenced block with the right language tag, copy-paste ready
- CVSS 3.1 score **and** vector, because the program copies it into its own system
- CVE and CWE links are appended, not left for the reader to look up
- a closing statement that testing stayed in scope and changed no data

## Mission control (browser)

```bash
hornet dashboard --workspace engagements --host 127.0.0.1 --port 8787
# expose on the LAN deliberately (optional shared secret):
hornet dashboard --host 0.0.0.0 --token "$(openssl rand -hex 16)"
```

A single-page dashboard streams live engagement state (poll every 3 s):

- **overview** — exposure gauge, severity distribution, ten-phase timeline, priority findings
- **findings** — filterable by severity, click any row for evidence, CVSS vector and references
- **phases** — per-phase status, findings and duration
- **console** — the append-only audit log rendered as a terminal
- **reports** — every deliverable, served straight from the workspace
- **side rail** — hosts, artefacts, Tor statistics, authorisation reference

API (for your own tooling): `/api/health`, `/api/engagements`, `/api/state?name=`,
`/api/findings?name=`, `/files/<workspace>/<path>`, `POST /api/kill`.

Security: binds `127.0.0.1` by default, optional token (`?token=` / `X-RS-Token`), file serving is
restricted to the workspace tree plus a suffix allowlist (no path traversal, no `.env` leaks).

## Multi-terminal parallel execution

Phases are scheduled in dependency stages and executed several at a time:

```
discovery  recon + scan  →  analysis  enum + vuln  →  access  exploit
           →  post-exploitation  privesc + persistence + cleanup  →  deliverables
```

```bash
# threads with per-phase logs (default)
hornet swarm acme.com --i-have-authorization --authorization-ref PO-1 -w 4

# one real terminal window per phase (tmux), watch them all live
hornet swarm acme.com --backend tmux --i-have-authorization --authorization-ref PO-1
tmux attach -t hornet-acme.com

# screen instead of tmux
hornet swarm acme.com --backend screen -w 4 --i-have-authorization --authorization-ref PO-1

# run a single phase later in its own terminal
hornet phase vulnerability_analysis --workspace engagements/acme.com-20260112-101500
hornet swarm-status --workspace engagements
```

Per-phase logs land in `<workspace>/logs/<phase>.log`; the merged result and timings in
`reporting/swarm.json`. A failing phase never stops the others.

## Paid / enterprise scanners

Two integration styles, both work with no licence at runtime:

**Ingestion** — parse the client's export and fold it into the report:

```bash
hornet run acme.com --scanner-import client-nessus.nessus \
                       --scanner-import qualys-vm.xml \
                       --scanner-import burp.xml \
                       --i-have-authorization --authorization-ref PO-1
```

| Format | Source | Notes |
|---|---|---|
| `.nessus` | Tenable Nessus | plugins, CVSS, CVE, plugin output as evidence |
| Qualys VM XML | Qualys VMDR | QID, CVE, diagnosis/solution |
| OpenVAS / GVM XML | Greenbone | NVT id, severity score, refs |
| Burp XML | PortSwigger | web issues with request/response snippets |
| Acunetix XML/JSON | Invicti | web findings |
| Nexpose XML | Rapid7 InsightVM | risk score, proof |
| Nuclei JSONL | ProjectDiscovery | template id, classification |
| Snyk JSON | Snyk | dependency/SCA findings |
| DefectDojo JSON | OWASP | aggregated findings |
| CSV | anything | generic column mapping |

Imported findings are tagged (`imported`, source), enriched from the offline CVE KB, de-duplicated
against hand-found issues, and **cross-referenced** — the report calls out which criticals the
scanner missed, which is usually the strongest argument for manual testing.

**Live API** (optional, credentials from the environment only, never from config):

```bash
export HORNET_NESSUS_URL=https://tenable.corp:8834
export HORNET_NESSUS_ACCESS_KEY=... HORNET_NESSUS_SECRET_KEY=...
export HORNET_QUALYS_URL=... HORNET_QUALYS_USERNAME=... HORNET_QUALYS_PASSWORD=...
export HORNET_GVM_HOST=... HORNET_GVM_USERNAME=... HORNET_GVM_PASSWORD=...
export HORNET_DEFECTDOJO_URL=... HORNET_DEFECTDOJO_API_KEY=...
```

## Offline / local model ("Claude offline")

Analysis runs against a model **on your machine** — no cloud, nothing leaves the host:

```bash
ollama serve && ollama pull qwen2.5:14b        # or llama3.1, mistral, deepseek-coder
hornet ai status                            # auto-discovers running servers
hornet ai enable                            # persist endpoint + model
hornet ai test                              # one round-trip
hornet run acme.com --ai ...                # narrative sections from the local model
```

Supported endpoints (any OpenAI-compatible `/v1/chat/completions`): Ollama, llama.cpp server,
LM Studio, vLLM, text-generation-webui, LocalAI, or a custom `--base-url`.

If no model is reachable, the **offline analyst** takes over: a deterministic engine over a
curated skills pack (10 skills mapping technique → MITRE ATT&CK → detection → control). The report
is never blocked on a model, and every number in it is reproducible.

## Depth-of-access validation (controlled C2)

For purple-team exercises that must answer "how deep could they get, and would you see it?".
This is a **labelled, time-boxed, self-removing** channel — not a stealth implant, by design:

```bash
# 1. operator listener (must be reachable from the target)
hornet validation serve --workspace engagements --port 8443 --minutes 30
#    add --allow-shell to permit interactive commands (opt-in, per run)

# 2. generate the artefact set for the in-scope target
hornet validation build engagements/acme.com-20260112-101500 \
    --operator-host 203.0.113.50 --operator-port 8443 --minutes 30 --shell

# 3. after the exercise
./cleanup.sh        # on the target; attach the output to the report
```

Guardrails baked in: `RS-VALIDATION-<campaign>` label in every filename, process and beacon;
hard TTL with self-deletion; scope check rejects beacons from hosts outside the engagement;
shell disabled unless explicitly enabled; every event logged to `validation/sessions.jsonl` and
rendered as a **Depth of Access Validation** section in the report. `POST /api/kill` on the
dashboard (or Ctrl-C in the listener) tells every beacon to exit immediately.

Why labelled rather than stealthy: a visible, expiring artefact produces better detection
telemetry. The deliverable is the *detection latency* — time from first beacon to first SOC alert.

---

## Usage

Every engagement needs **written authorisation** recorded in the report:

```bash
hornet run target.example.com \
  --i-have-authorization \
  --authorization-ref "PO-2026-0142 / Acme Corp, signed 2026-01-08"
```

### Common invocations

```bash
# Passive OSINT only — no packets beyond public data sources
hornet run acme.com --playbook osint-only --i-have-authorization --authorization-ref PO-1

# Web application deep dive, Tor on, active validation
hornet run https://app.acme.com --playbook web-application \
  --i-have-authorization --authorization-ref PO-2 --active

# External perimeter, explicit scope file
hornet run acme.com --scope-file scope.txt --profile standard \
  --i-have-authorization --authorization-ref PO-3

# Internal AD assessment (Tor off — needs your real source IP)
hornet run 10.10.0.0/24 --playbook internal-active-directory --no-tor \
  --i-have-authorization --authorization-ref PO-4

# Audit the machine you are sitting on
hornet run localhost --playbook local-hardening-audit --no-tor

# Rehearse first: plan everything, execute nothing
hornet run acme.com --dry-run --profile full

# Resume / review / rebuild
hornet list
hornet resume engagements/acme.com-20260112-101500 --phase report
hornet show engagements/acme.com-20260112-101500 --severity critical
hornet report build engagements/acme.com-20260112-101500 --formats html,pdf
```

### Scope file

```
# scope.txt — comments allowed
acme.com
*.acme.com
10.10.0.0/24
!dev.acme.com          # explicit exclusion always wins
```

A target outside this file is refused *before* any packet is sent.

### Tor control

```bash
hornet tor status                  # daemon, bootstrap, circuits, exit nodes, current IP
hornet tor rotate --times 5        # NEWNYM + verified IP change
hornet tor monitor --interval 45   # continuous rotation with live history
hornet tor check                   # IsTor verification + clearnet comparison
hornet tor clean                   # stop the managed instance
```

Mid-engagement behaviour:

* every HTTP request and every external tool inherits `ALL_PROXY=socks5h://127.0.0.1:9050`;
* `tor.rotate_every` (default 10 requests) triggers `SIGNAL NEWNYM` and the new exit IP is
  confirmed before it is recorded — never a stale "rotated" claim;
* `tor.require_tor: true` (default) **aborts** the engagement if `check.torproject.org` says
  `IsTor=false`, so a misconfigured proxy can never leak the operator's address;
* exit IP history is written to `reporting/tor-sessions.json` and summarised on the report cover;
* censored networks: put `obfs4`/`snowflake` bridges in `tor.bridges` and Tor will use them.

---

## Configuration

```bash
hornet config init          # ~/.hornet/config.yaml (mode 0600)
hornet config show          # effective values
hornet config torrc         # torrc that a managed instance would use
```

Environment variables override the file:

| Variable | Effect |
|---|---|
| `HORNET_TOR=1` | force Tor on |
| `HORNET_DRY_RUN=1` | plan only |
| `HORNET_AI_KEY` | LLM provider key |
| `HORNET_AI_MODEL` | model name |
| `HORNET_AI_BASE_URL` | custom OpenAI-compatible endpoint (Ollama, vLLM, gateway) |
| `HORNET_WORKSPACE` | output root |
| `HORNET_TOR_PASSWORD` | control-port password |

### AI analysis (optional)

```yaml
ai:
  enabled: true
  provider: openai
  model: gpt-4o-mini
  api_key: ""                 # or HORNET_AI_KEY
  base_url: ""                # e.g. http://localhost:11434/v1 for Ollama
  offline_fallback: true
```

If no key is configured — or the endpoint is unreachable — a deterministic **offline analyst**
writes the same report sections from structured data. Reports never depend on a network call,
and only findings + asset metadata are ever sent (never credentials or loot).

---

## Playbooks

Scenario recipes ship as YAML (`hornet/playbooks/`):

| Playbook | Tor | Active | Phases |
|---|---|---|---|
| `external-perimeter` | ✔ | ✔ | recon → scan → enum → vuln → exploit → report → remedy |
| `web-application` | ✔ | ✔ | recon → scan → enum → vuln → exploit → report → remedy |
| `internal-active-directory` | ✘ | ✔ | scan → enum → vuln → exploit → privesc → persistence → cleanup → report → remedy |
| `cloud-posture` | ✔ | ✔ | recon → scan → vuln → report → remedy |
| `osint-only` | ✔ | ✘ | recon → report |
| `purple-validation` | ✔ | ✔ | recon → scan → enum → vuln → cleanup → report → remedy |
| `local-hardening-audit` | ✘ | ✘ | privesc → persistence → cleanup → report → remedy |

```bash
hornet playbooks                    # list
hornet playbooks --show osint-only  # full details + operator notes
```

Write your own: copy a YAML file, change the phases, keep it in version control.

---

## The report

`report/hornet-<target>.html` is a **single self-contained file** — no CDN, no fonts to
fetch, safe to email and printable. Sections:

1. **Cover** — classification, target, risk gauge, authorization reference, report ID
2. **Executive summary** — exposure index, severity distribution, plain-language verdict
3. **Scope & methodology** — phase table with real durations and status
4. **Findings overview** — sortable-by-risk matrix
5. **Attack chains** — how individual findings combine into real impact
6. **Technical findings** — description, business impact, remediation, CVSS vector, evidence,
   references, CWE/CVE tags
7. **Remediation roadmap** — 24h / 7d / 30d / 90d buckets with control mapping
8. **Detection guidance** — telemetry sources and suggested rules for the blue team
9. **Appendix** — host inventory, full command log, artefact timeline, handling notice

It also exports **Markdown** (for wikis and tickets), **JSON** (machine-readable, `--resume`
format), **CSV** (for issue tracker import) and **PDF** when a renderer is present.

---

## Architecture

```
hornet/
├── cli.py              typer CLI (run, resume, list, show, tor, tools, config, report, doctor)
├── orchestrator.py     campaign lifecycle, phase registry, profiles
├── core.py             Context (shared state) + PhaseAgent base class
├── models.py           Campaign, PhaseResult, Finding, Host, Port, Target
├── scope.py            ScopeGuard — the authorisation + scope gate
├── workspace.py        engagement directory, audit log, state persistence
├── config.py           YAML config + env overrides
├── tor/                controller.py (control protocol) · manager.py (daemon) · rotator.py (NEWNYM)
├── tools/              registry.py (55+ tools) · runner.py (safe exec) · http.py (proxied client)
├── intel/              cvss.py (CVSS 3.1 calculator) · feeds.py (CVE cache + offline KB)
├── ai/                 analyst.py (LLM + offline) · backend.py (local models) · skills.py
├── intel/              cvss.py · feeds.py · scanners.py · chains.py · codereview.py · attack.py
├── swarm.py            parallel + multi-terminal orchestration
├── retest.py           baseline → check → diff (proves a fix)
├── backup.py           full archive: config, env, toolchain, workspaces
├── queue.py            durable job queue, per-host token buckets, crash resume
├── dashboard/          app.py (stdlib HTTP) · state.py · static/index.html
├── validation/         payloads.py (labelled artefacts) · server.py (TTL C2 listener)
├── report/             generator.py · voice.py (humanised prose) · bugbounty.py · templates/
├── playbooks/          one YAML per scenario
└── phases/             one agent per phase
```

Design rules that keep it maintainable:

* **No `shell=True`, ever.** Commands are argv arrays; target-derived strings cannot inject.
* **Phase isolation.** An agent exception is recorded as `failed` and the campaign continues.
* **Idempotent state.** `campaign.json` is rewritten after every phase; `--resume` picks up
  exactly where you stopped.
* **Proxied by default.** `HTTPClient` is the only web entry point, so no code path can
  accidentally bypass Tor.
* **Offline-first.** CVE lookups cache to `~/.hornet/cache`, the KB ships in-tree.

---

## What Hornet deliberately does not do

These are design decisions, not missing features:

| Not implemented | Why | What it gives you instead |
|---|---|---|
| Weaponised exploit payloads | A framework that ships 0-days is unusable in a professional engagement and illegal in most contexts | Non-destructive validation that *proves* exploitability, plus a reviewed Metasploit `check` plan |
| Log wiping / timestomping / anti-forensics | Hides attacker activity from the people you are paid to help; corrupts the evidence chain | Artefact register, cleanup checklist, defender timeline |
| Stealth implants / anti-forensic C2 | Hiding from the defenders you were hired to help defeats the purpose | A *labelled, TTL-bound, self-removing* validation channel (`hornet validation`) that produces real detection telemetry, plus a persistence-surface audit |
| Brute-force floods | Locks accounts, trips SOC alerts, is not how real intrusions start | Single attempt per known-default pair, throttled, with results recorded |

If an engagement genuinely needs implant-based persistence, that is a separate authorisation
with a licensed C2 platform — and it should be built for that client, not baked into a tool.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Tor is not installed` | `sudo apt install -y tor tor-geoipdb` |
| `Cannot reach Tor control port` | `hornet tor start` (writes its own torrc), or check `ControlPort` in `/etc/tor/torrc` |
| Tor will not bootstrap (censored network) | Add `obfs4`/`snowflake` bridges to `tor.bridges` in the config |
| `chatty output` / too verbose | `--quiet`, or `-v` for detail |
| `nuclei` missing | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && nuclei -update-templates` |
| PDF not produced | `pip install -e ".[pdf]"` + `sudo apt install libpango-1.0-0`, or install chromium |
| Permission errors during a scan | nmap SYN scans need root; run `sudo -E .venv/bin/hornet ...` or use connect scans |
| Report path has `:` or spaces | Fixed — filenames are sanitised; old workspaces are still readable |

`hornet doctor --tor` checks Python deps, external tools and live Tor connectivity in one go.

---

## Tests

```bash
pip install -e ".[dev]"
pytest -q          # 100% offline: no packets leave the machine
```

329 tests, all offline. Coverage includes scope enforcement, the authorisation gate, CVSS 3.1
scoring against known vectors, the Tor control protocol (parsers, torrc, rotation logic), tool
execution and dry-run semantics, report rendering in all formats, XSS-safety of the Markdown
renderer, all ten scanner export parsers, dashboard API + path-traversal and token enforcement,
swarm staging and failure isolation, and the validation channel's label, scope, TTL, shell-gating
kill-switch guarantees, the humanising layer (title clean-up, step splitting, technique
classification, style gate, reading level), bug-bounty output for every supported profile, and
the wave-5 engines: the authorisation matrix (including a **zero-false-positive** test against a
correctly written application), all four business-logic playbooks and their schema validation,
the federation review across SAML/OAuth/OIDC decoding, signature coverage, PKCE, state,
nonce and metadata checks, JWT analysis (parsing, verification, offline cracking, forging,
header abuse, lifetime and claim hygiene) and every web probe — including the negative cases
that matter most: an echoing page must not look injectable, an escaped reflection must not look
like XSS, and a strongly signed short-lived token must produce zero findings.

---

## Legal

Use Hornet only against systems you own or have **written** permission to test. Keep the
authorisation document, respect the agreed window and scope, and report anything unexpected
immediately. The maintainers accept no liability for misuse. See [SECURITY.md](SECURITY.md).

<div align="center">

*Think like a hacker, protect like a pro.*

</div>

<div align="center">

# RedStrike

**Multi-agent red team operations framework — recon to report in one pipeline.**

Anonymised by Tor · Ten-phase lifecycle · Premium client deliverables · Zero-dependency core

`Python 3.9+` · `Kali / Debian / Ubuntu` · `MIT licensed`

</div>

---

> **Think like a hacker, protect like a pro.**
> RedStrike is built for **authorised** security testing. Every active action is gated behind
> an explicit authorisation flag *and* a scope check. Read [SECURITY.md](SECURITY.md) before
> your first run — testing systems you do not own is a criminal offence in most jurisdictions.

---

## What it is

RedStrike is a red-team framework that turns the ten-phase kill chain into one orchestrated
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
redstrike doctor            # verify the environment
```

That is the whole install. **Every external security tool is optional** — RedStrike degrades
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
redstrike tor start          # isolated instance with its own DataDirectory + ControlPort
redstrike tor check          # verifies IsTor=true and that the exit IP ≠ your clearnet IP
```

RedStrike does **not** rely on `service tor start` or root-owned state: it writes its own
`torrc`, runs Tor as your user, and talks to the control port with a built-in protocol client
(no `stem` dependency).

### Full tool arsenal (optional)

```bash
redstrike tools install-plan            # grouped by package, ready to copy/paste
redstrike tools install-plan --shell > install.sh   # review, then run
redstrike tools list --missing          # what is absent right now
```

### See it before you run it

```bash
python examples/demo_report.py     # synthetic data, zero network traffic
open examples/demo-report.html
```

The generated files in `examples/` are a full sample deliverable — cover, gauge, findings,
attack chains, roadmap, detection guidance and appendix.

---

## Usage

Every engagement needs **written authorisation** recorded in the report:

```bash
redstrike run target.example.com \
  --i-have-authorization \
  --authorization-ref "PO-2026-0142 / Acme Corp, signed 2026-01-08"
```

### Common invocations

```bash
# Passive OSINT only — no packets beyond public data sources
redstrike run acme.com --playbook osint-only --i-have-authorization --authorization-ref PO-1

# Web application deep dive, Tor on, active validation
redstrike run https://app.acme.com --playbook web-application \
  --i-have-authorization --authorization-ref PO-2 --active

# External perimeter, explicit scope file
redstrike run acme.com --scope-file scope.txt --profile standard \
  --i-have-authorization --authorization-ref PO-3

# Internal AD assessment (Tor off — needs your real source IP)
redstrike run 10.10.0.0/24 --playbook internal-active-directory --no-tor \
  --i-have-authorization --authorization-ref PO-4

# Audit the machine you are sitting on
redstrike run localhost --playbook local-hardening-audit --no-tor

# Rehearse first: plan everything, execute nothing
redstrike run acme.com --dry-run --profile full

# Resume / review / rebuild
redstrike list
redstrike resume engagements/acme.com-20260112-101500 --phase report
redstrike show engagements/acme.com-20260112-101500 --severity critical
redstrike report build engagements/acme.com-20260112-101500 --formats html,pdf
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
redstrike tor status                  # daemon, bootstrap, circuits, exit nodes, current IP
redstrike tor rotate --times 5        # NEWNYM + verified IP change
redstrike tor monitor --interval 45   # continuous rotation with live history
redstrike tor check                   # IsTor verification + clearnet comparison
redstrike tor clean                   # stop the managed instance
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
redstrike config init          # ~/.redstrike/config.yaml (mode 0600)
redstrike config show          # effective values
redstrike config torrc         # torrc that a managed instance would use
```

Environment variables override the file:

| Variable | Effect |
|---|---|
| `REDSTRIKE_TOR=1` | force Tor on |
| `REDSTRIKE_DRY_RUN=1` | plan only |
| `REDSTRIKE_AI_KEY` | LLM provider key |
| `REDSTRIKE_AI_MODEL` | model name |
| `REDSTRIKE_AI_BASE_URL` | custom OpenAI-compatible endpoint (Ollama, vLLM, gateway) |
| `REDSTRIKE_WORKSPACE` | output root |
| `REDSTRIKE_TOR_PASSWORD` | control-port password |

### AI analysis (optional)

```yaml
ai:
  enabled: true
  provider: openai
  model: gpt-4o-mini
  api_key: ""                 # or REDSTRIKE_AI_KEY
  base_url: ""                # e.g. http://localhost:11434/v1 for Ollama
  offline_fallback: true
```

If no key is configured — or the endpoint is unreachable — a deterministic **offline analyst**
writes the same report sections from structured data. Reports never depend on a network call,
and only findings + asset metadata are ever sent (never credentials or loot).

---

## Playbooks

Scenario recipes ship as YAML (`redstrike/playbooks/`):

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
redstrike playbooks                    # list
redstrike playbooks --show osint-only  # full details + operator notes
```

Write your own: copy a YAML file, change the phases, keep it in version control.

---

## The report

`report/redstrike-<target>.html` is a **single self-contained file** — no CDN, no fonts to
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
redstrike/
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
├── ai/                 analyst.py (LLM + deterministic offline analyst)
├── report/             generator.py · markdown.py · templates/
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
* **Offline-first.** CVE lookups cache to `~/.redstrike/cache`, the KB ships in-tree.

---

## What RedStrike deliberately does not do

These are design decisions, not missing features:

| Not implemented | Why | What it gives you instead |
|---|---|---|
| Weaponised exploit payloads | A framework that ships 0-days is unusable in a professional engagement and illegal in most contexts | Non-destructive validation that *proves* exploitability, plus a reviewed Metasploit `check` plan |
| Log wiping / timestomping / anti-forensics | Hides attacker activity from the people you are paid to help; corrupts the evidence chain | Artefact register, cleanup checklist, defender timeline |
| Self-installing backdoors / C2 implants | Outside the scope of an assessment and a legal minefield | Persistence-surface audit + detection mapping; real C2 work belongs in a licensed, separately authorised engagement |
| Brute-force floods | Locks accounts, trips SOC alerts, is not how real intrusions start | Single attempt per known-default pair, throttled, with results recorded |

If an engagement genuinely needs implant-based persistence, that is a separate authorisation
with a licensed C2 platform — and it should be built for that client, not baked into a tool.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Tor is not installed` | `sudo apt install -y tor tor-geoipdb` |
| `Cannot reach Tor control port` | `redstrike tor start` (writes its own torrc), or check `ControlPort` in `/etc/tor/torrc` |
| Tor will not bootstrap (censored network) | Add `obfs4`/`snowflake` bridges to `tor.bridges` in the config |
| `chatty output` / too verbose | `--quiet`, or `-v` for detail |
| `nuclei` missing | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && nuclei -update-templates` |
| PDF not produced | `pip install -e ".[pdf]"` + `sudo apt install libpango-1.0-0`, or install chromium |
| Permission errors during a scan | nmap SYN scans need root; run `sudo -E .venv/bin/redstrike ...` or use connect scans |
| Report path has `:` or spaces | Fixed — filenames are sanitised; old workspaces are still readable |

`redstrike doctor --tor` checks Python deps, external tools and live Tor connectivity in one go.

---

## Tests

```bash
pip install -e ".[dev]"
pytest -q          # 100% offline: no packets leave the machine
```

Coverage includes scope enforcement, the authorisation gate, CVSS 3.1 scoring against known
vectors, the Tor control protocol (parsers, torrc, rotation logic), tool execution and dry-run
semantics, report rendering in all formats, and XSS-safety of the Markdown renderer.

---

## Legal

Use RedStrike only against systems you own or have **written** permission to test. Keep the
authorisation document, respect the agreed window and scope, and report anything unexpected
immediately. The maintainers accept no liability for misuse. See [SECURITY.md](SECURITY.md).

<div align="center">

*Think like a hacker, protect like a pro.*

</div>

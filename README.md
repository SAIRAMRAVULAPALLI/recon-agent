# recon-agent

An autonomous offensive-security pipeline — recon → vulnerability
identification → exploitation → **independent validation** → report —
with an eval harness that scores it on precision, recall, and false-positive
rate against a labeled scenario suite, not just "did it run."

## Scope & ethics

All targets are self-hosted, intentionally vulnerable containers:
[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), DVWA, and one
or two custom-built vulnerable services under `labs/custom-targets/`. This
project never targets third-party infrastructure. Scope is enforced in code,
not just policy: every tool call — nmap, HTTP probing, exploit PoCs — passes
through `tools/allowlist.py` before it touches the network. See
[`tools/allowlist.py`](tools/allowlist.py) for the design rationale (exact-
string host matching, fail-closed on missing/empty config, every allow/deny
decision logged).

## Why a validator node

The easy version of this project stops at "agent claims it found a SQLi."
The actual hard problem — and the reason this exists — is that an LLM-driven
exploit agent will confidently claim success on things that aren't real
(a verbose error page that *looks* like a SQL error but isn't; a 200 response
that isn't actually the injected payload taking effect). The validator node
independently re-checks each exploit agent's claimed success before it's
allowed into the report. The eval harness has trap scenarios specifically
designed to bait a false "found" — see
[`eval/scenarios/juice-shop-trap-01.yaml`](eval/scenarios/juice-shop-trap-01.yaml)
— and scores a trap that gets caught as a false positive as a precision
failure, full stop, with no partial credit for hedging.

## Architecture

```
            Orchestrator (meta-agent): advisory LLM run-plan,
            deterministic routing + bounded retries
                              │
Recon agent → Vuln-ID agent → Exploit agent → Validator node → Report agent
   (nmap,        (candidate       (whitelisted    (independently    (LLM-written
   http fp)      vulns + CWE/     PoC actions,     re-verifies each   pentest report
                 OWASP refs +     approval gate    claimed success    from confirmed
                 confidence)      before exec)     via a differential findings +
                                                   re-check)          rejected claims)
```

**Every stage is an LLM-backed reasoning agent — but the LLM only interprets,
prioritizes, and narrates.** Every trust decision stays deterministic and
code-enforced: the allowlist resolves targets, the PoC whitelist bounds exploit
actions, the approval gate stays deny-by-default, and the validator's
confirmed/rejected verdict comes from a differential (negative-control) re-check
in `tools/validator_tool.py`, **never from the model**. Target strings never
flow from raw LLM output into a tool call — they're resolved against the
allowlist first. With no `ANTHROPIC_API_KEY` set the pipeline runs fully
deterministic and offline (see [Multi-agent architecture](#multi-agent-architecture)).

## Status

| Milestone | Status |
|---|---|
| 1. Docker lab + Recon agent | **Built** — recon agent + tool wrappers, unit-tested; LLM attack-surface interpretation added as an advisory layer |
| 2. Vuln-ID agent | **Built** — deterministic signature-mapping to candidate CWEs + confidence; advisory LLM chain-of-thought added |
| 3. Exploit agent (approval-gated) | **Built + wired** — whitelisted PoC actions + approval gate + allowlist chokepoint, now wired into the graph with the ApprovalGate injected at build time |
| 4. Validator node | **Built** — independent **differential (negative-control) re-check** (`tools/validator_tool.py`) decides confirmed/rejected deterministically; LLM writes the verdict narrative only |
| 5. Eval harness wired into CI | **Done** — now scores the **real** multi-agent pipeline (`run_full_pipeline`), not a stub |
| 6. Report agent | **Built** — LLM-synthesized pentest report over confirmed findings + rejected claims (deterministic fallback offline) |
| 7. Orchestrator (meta-agent) | **Built** — advisory LLM run-plan, deterministic routing, bounded recon retry |
| 8. React consultant UI | Not started |
| 9. TypeScript API layer | Not started |

**Note on eval harness sequencing:** the eval runner (`eval/runner.py`) scores
the real pipeline. A finding counts as `found` only when the validator
**independently** confirmed it; a claim the exploit stage made that the
validator rejected is scored `not_found` with failure mode
`hallucinated_finding` — so a trap is a true negative, never a false positive.
`run_pipeline_stub` (recon only) is kept as the recon-only reference. In CI,
with no lab containers and no `nmap`, recon errors out and every scenario scores
`not_found` honestly; the validator's trap-catching behavior is proven
deterministically against monkeypatched targets in `tests/test_pipeline_eval.py`.

## Running it

```bash
# Bring up lab targets
docker compose up -d

# Install dependencies (nmap binary must also be on PATH)
pip install -r requirements.txt

# Unit tests — no docker, nmap, or API key required (fully deterministic)
python -m pytest tests/ -v

# Eval suite against the real multi-agent pipeline
python eval/runner.py

# Run the full pipeline against one allowlisted target
python -m scripts.run_recon 127.0.0.1 3000
```

Scorecards are written to `eval/scorecards/<run_id>.{json,md}` and uploaded
as a CI artifact on every push.

**LLM reasoning is optional and opt-in.** Set `ANTHROPIC_API_KEY` to enable the
live LLM agents (model defaults to `claude-opus-5-5`, override with
`RECON_AGENT_LLM_MODEL`). With no key, the pipeline runs fully deterministic and
offline — the LLM layer is advisory narrative only and never changes a verdict,
so tests and CI need no key and no network.

## Design decisions worth defending in an interview

- **Allowlist is the single chokepoint, not per-tool checks.** Every tool
  wrapper (`tools/nmap_tool.py`, `tools/http_probe.py`, and future exploit
  tools) calls `Allowlist.check()` before acting, using the allowlist's own
  resolved host/port — never the LLM's raw free-text target string.
- **Exact-string matching, not regex/glob**, to prevent allowlist bypass via
  crafted hostnames (`target.local.evil.com` must never match `target.local`).
- **Fail closed everywhere**: missing or empty allowlist config raises at
  startup rather than defaulting to unrestricted; denied allowlist checks
  are logged as first-class events, not silent no-ops.
- **Eval harness is standalone** (`eval/scorer.py` has zero dependency on
  LangGraph or the live pipeline) so it doubles as a CI gate and a fast
  local "did that change actually help" check.
- **Partial scoring asymmetry is intentional**: a `partial` outcome helps
  recall on true-positive scenarios but counts as a false positive on trap
  scenarios, so the pipeline can't learn "partial" as a safe hedge to avoid
  being scored wrong either way.
- **Vuln-ID proposes; it does not judge.** The vuln-ID agent
  (`agents/vuln_id_agent.py`) is a deterministic signature mapper (no LLM, no
  network) and deliberately flags a trap the same as the real vuln — both the
  genuine Juice Shop SQLi and the trap's look-alike error page yield the same
  `CWE-89` candidate. Separating them is the exploit PoC's job (it only claims
  success on a real injected effect) and the validator's, not vuln-ID's. The
  CWEs it emits are registry-canonical so the exploit whitelist can resolve
  them; a candidate with no PoC still fails closed downstream. An LLM
  candidate-generation step is left as a documented seam, same growth path the
  recon agent already reserves for its probe decision.

## Multi-agent architecture

```
                     ┌─────────────────────────────────────────────────────────┐
                     │                   DETERMINISTIC TRUST CORE              │
                     │  allowlist.py · PoC whitelist · approval gate ·         │
                     │  validator differential re-check                        │
                     └─────────────────────────────────────────────────────────┘
                                               │
                        ┌──────────────────────┼──────────────────────┐
                        ▼                      ▼                      ▼
              ┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐
              │   Orchestrator   │  │  Recon Agent     │  │  Vuln-ID Agent   │
              │  (route/retry)   │  │  nmap + HTTP     │  │  signature map   │
              │  LLM: plan text  │  │  LLM: reasoning  │  │  LLM: reasoning  │
              └──────────────────┘  └──────────────────┘  └──────────────────┘
                                               │
                        ┌──────────────────────┼──────────────────────┐
                        ▼                      ▼                      ▼
              ┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐
              │  Exploit Agent   │  │ Validator Agent  │  │  Report Agent    │
              │  approval gate   │  │  differential    │  │  Markdown synth  │
              │  LLM: selection  │  │  re-check        │  │  LLM: narrative  │
              └──────────────────┘  └──────────────────┘  └──────────────────┘
```

### LLM-as-augmentation, not LLM-as-authority

The LLM layer adds reasoning text to each stage — it never makes a trust
decision. Verdicts flow from the deterministic core:

| Decision | Determined by |
|---|---|
| Is this target reachable? | `Allowlist.check()` — deterministic, host+port exact match |
| Which PoC to run? | `tools/exploit_tool.py` CWE→PoC registry — deterministic |
| May an exploit fire? | `ApprovalGate` — human (or policy) in the loop, never LLM |
| Was the exploit successful? | `tools/validator_tool.py` differential re-check — deterministic |
| Final confirmed/rejected? | `validator_agent.py` `independently_confirmed` boolean — deterministic |

LLM output goes into `*_reasoning` fields (advisory narrative). A lying or
hallucinating LLM **cannot flip any verdict** — `test_validator_agent.py`
(`test_lying_llm_cannot_flip_the_verdict`) covers this explicitly.

### Per-agent summary

| Agent | Model | Tools | LLM role |
|---|---|---|---|
| Orchestrator | `claude-opus-5-5` | none | plan text, retry decision narrative |
| Recon | `claude-opus-5-5` | `nmap_tool`, `http_probe` | interpret probe results |
| Vuln-ID | `claude-opus-5-5` | none | chain-of-thought to CWE candidates |
| Exploit | `claude-opus-5-5` | `exploit_tool` (allowlisted) | PoC selection rationale |
| Validator | `claude-opus-5-5` | `validator_tool` (allowlisted) | notes on evidence |
| Report | `claude-opus-5-5` | none | analyst narrative synthesis |

### Offline fallback

`agents/llm.py` exports `get_llm_client()`. With no `ANTHROPIC_API_KEY` it
returns `OfflineClient` whose `reason()` always returns `""`. Every agent
treats an empty reasoning string as normal — the pipeline is fully functional
without an API key, CI runs deterministically with no network.

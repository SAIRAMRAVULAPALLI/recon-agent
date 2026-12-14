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
Recon agent → Vuln-ID agent → Exploit agent → Validator node → Report
   (nmap,        (candidate       (whitelisted    (independently
   http fp)      vulns + CWE/     PoC actions,     re-verifies each
                 OWASP refs +     approval gate    exploit agent's
                 confidence)      before exec)     claimed success)
```

Every stage is gated by the same allowlist chokepoint. Target strings never
flow from raw LLM output into a tool call — they're resolved against the
allowlist first.

## Status

| Milestone | Status |
|---|---|
| 1. Docker lab + Recon agent | **In progress** — recon agent + tool wrappers built and unit-tested; docker-compose targets defined |
| 2. Vuln-ID agent | **Built** — deterministic signature-mapping from recon fingerprints to candidate CWEs + confidence, unit-tested; wired into the graph (`recon → vuln_id`). LLM candidate-generation left as a documented seam |
| 3. Exploit agent (approval-gated) | **Built** — whitelisted PoC actions + explicit approval gate + allowlist chokepoint, unit-tested; graph wiring still deferred (needs an ApprovalGate injected into the node) |
| 4. Validator node | Not started |
| 5. Eval harness wired into CI | **Done ahead of schedule** — see below |
| 6. React consultant UI | Not started |
| 7. TypeScript API layer | Not started |

**Note on eval harness sequencing:** the eval runner (`eval/runner.py`) is
wired in now, at milestone 1, rather than after the full pipeline exists.
Until vuln-id/exploit/validator are built, it cannot claim to find anything
real — `run_pipeline_stub` always returns `not_found`, which the scorer
correctly counts as a false negative on true-positive scenarios (a tracked,
visible gap) and a true negative on trap scenarios (right answer, wrong
reason). This keeps the harness itself — scenario loading, allowlist
enforcement, scorecard generation, CI gating — proven correct from day one,
so later milestones only have to swap in real pipeline logic, not debug the
harness at the same time.

## Running it

```bash
# Bring up lab targets
docker compose up -d

# Install dependencies (nmap binary must also be on PATH)
pip install -r requirements.txt

# Unit tests — no docker or nmap required
python -m pytest tests/ -v

# Eval suite against whatever pipeline exists so far
python eval/runner.py
```

Scorecards are written to `eval/scorecards/<run_id>.{json,md}` and uploaded
as a CI artifact on every push.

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

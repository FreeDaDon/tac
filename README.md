# TAC Toolkit — Expert Agentic Engineering Playbook

A production-grade framework for running AI coding agents **out of the loop** safely: turning
an issue into a validated PR, with worktree isolation, typed trust boundaries, self-healing test
loops, an adversarial red-team gate, cost budgets, a live control plane, and runnable domain packs
for **Software Engineering, DevOps/IaC, SOC, IAM, MCP/AI-connector governance and GCP SRE**.

It generalizes the Tactical Agentic Coding course architecture (TAC-2 → TAC-8) and fixes the
places where the course code was educational rather than safe. See
[01-tac-progression](docs/playbook/01-tac-progression.md) for the mapping and the list of fixes.

```
issue ─▶ plan ─▶ build ─▶ test+repair ─▶ e2e+repair ─▶ review+patch ─▶ red team ─▶ document ─▶ ship*
           └── each step: deterministic code orchestrating one focused agent ──┘      *5 locks, ZTE only
```

## Quickstart

```bash
uv sync && (cd app/client && npm ci && npm run build)
scripts/check.sh                                   # every gate, locally

# zero-cost dry run of the whole pipeline (mock agent, real gates, real worktree)
TAC_AGENT_RUNNER=mock uv run adws/adw_sdlc_iso.py --issue-file specs/examples/issue.md

# real run (needs ANTHROPIC_API_KEY or a logged-in `claude` CLI)
uv run adws/adw_sdlc_iso.py --issue 42                  # GitHub issue -> PR
uv run adws/adw_domain_iso.py --pack soc --input core/fixtures/soc/auth.log
uv run adws/adw_domain_iso.py --pack mcp_gov --input core/fixtures/mcp_gov --fail-on high   # AI connector intake
uv run adws/adw_domain_iso.py --pack gcp_sre --input core/fixtures/gcp_sre                   # GCP SRE triage
scripts/start.sh                                         # dashboard at http://127.0.0.1:8000
```

## Layout

| Path | What it is |
|---|---|
| `adws/` | AI Developer Workflows: `adw_{plan,build,test,review,redteam,document,ship}_iso.py`, the composites `adw_sdlc_iso.py` and `adw_sdlc_zte_iso.py`, and `adw_domain_iso.py` |
| `adws/adw_modules/` | state, agent runner, model router, budget, cache, security, gates, repair, redteam, memory, KPIs, telemetry, git, GitHub, worktree, Jev typed decisions |
| `adws/adw_triggers/` | HMAC-verified webhook, cron poller, Todone `tasks.md` queue |
| `.claude/` | slash-command templates (the prompt layer), fail-closed hooks, hardened `settings.json` |
| `core/` | deterministic domain tools, no LLM calls: security, devops, soc, iam, mcp_gov, gcp_sre, export (md/json/SARIF), fixtures |
| `app/` | control plane: FastAPI with a WebSocket event stream, and a Vite/TypeScript operator console |
| `agent/` | runtime: run state and events, KPIs (`agentic_kpis.md`), lessons memory, reports |
| `specs/` | plan templates in `specs/templates/` (feature, bug, chore, patch, infra_change, incident_triage, access_review, ai_connector_review, gcp_sre_incident) and generated plans |
| `docs/playbook/` | the playbook: start at [00-principles](docs/playbook/00-principles.md) |
| `infra/terraform/` | optional IaC: the `mcp-connector` module renders an MCP server manifest in the exact shape `core/mcp_gov/manifest.py` scans, with its own variable validations mirroring the scanner's rules (wildcard or admin scopes, non-DNS/loopback/metadata URLs, broad audience, duplicate tools, open input schemas) and a per-environment workspace guard so a bad connector config fails at `terraform plan` before it ever reaches the scanner. Never talks to a real platform — only the `local` provider, rendering JSON files to disk. See [`infra/terraform/README.md`](infra/terraform/README.md). |

## Guarantees (enforced in code, covered by tests)

**Read this first.** These controls hold against an agent that is careless, and they make a
prompt-injected agent's job much harder. They are not a sandbox. An agent runs as your Unix user
with a shell, so a determined injected agent can still reach anything that user can reach (files
outside its folder, other processes, the network through an interpreter). The real boundary is a
disposable container with no credentials: see
[`docs/playbook/03-security-model.md`](docs/playbook/03-security-model.md). Until you run that way,
keep Zero-Touch off wherever untrusted people can write issue text.

- **Model output is untrusted.** Every agent response is parsed into a pydantic schema. Malformed output is a failed attempt, never a pass. Model-supplied paths must resolve inside the run's worktree.
- **Untrusted input is fenced.** Issue, log and webhook content is sanitized, marked with injection signals, and handed to agents as a file path.
- **Isolation.** Each run gets its own git worktree, its own port pair (backend 9100–9149, frontend 9150–9199), and its own database file. No secrets are copied into worktrees, and subprocesses get an allowlisted environment. No agent runs in the main checkout: an agent without a worktree (classifier, branch namer, commit-message writer, `/reflect`, domain analysts) runs in an empty scratch folder with no shell, edit, web or MCP tools, and the red-team reviewer is read-only too.
- **Triggers need trusted people on both ends.** A GitHub run starts only when the issue author and the person who labeled or commented are both in `TAC_TRIGGER_ALLOWED_USERS`. The workflow comes from the label just added (or the `/adw` command), never from older labels, and the run refuses to start if the issue title or body changed after that approval. Signed webhook bodies are deduplicated and must be recent, and the body size is checked before the body is read.
- **`--dangerously-skip-permissions`** is only used inside `trees/<adw_id>` **and** with `TAC_ALLOW_SKIP_PERMISSIONS=1`. Otherwise agents run under `settings.json` with a fail-closed `PreToolUse` hook.
- **Narrow self-healing.** One failing check leads to one focused repair agent. The loop stops when failures stop changing.
- **Gates judge from the main checkout.** Gate commands, templates, settings and hooks come from the main checkout, so the agent being judged can't weaken them. Branches that edit guardrails (`.claude/`, CI, `.mcp.json`, `CLAUDE.md`), gate configuration (`[tool.pytest]`, `[tool.ruff]`, `[tool.mypy]`, `[tool.tac]`, npm build/test scripts) or test collection fail the red-team gate. So do separate tool configs (`pytest.ini`, `mypy.ini`, `ruff.toml`, `setup.cfg`, `tox.ini`, `conftest.py`, `tsconfig*.json`, `vite.config.*`, `.pth`, `sitecustomize.py`), any added pytest hook or plugin, file-wide opt-outs (`# ruff: noqa`, `# mypy: ignore-errors`, `@ts-nocheck`), focused or conditional JS tests (`it.only`, `test.skipIf`), and a diff too large for the reviewer to read in full. A renamed file is checked under both names.
- **A skipped test is not a pass.** Unless it is listed in `[tool.tac].allowed_skips` of the main checkout.
- **Verdicts are bound to commits.** Every gate records the commit it judged. If review patches or the documenter change code after the tests ran, test and review re-run until no verdict is stale; red team runs last, on the final diff. A `--resume`d run re-checks every verdict before it reports success.
- **Agents are not handed GitHub or Jev credentials.** The orchestrator pushes, opens PRs and calls Jev itself. Agents and the code they wrote (gates, the app under test) run with an empty `HOME`, so `gh`, git credential helpers, SSH keys and your own Claude Code settings are not there to use or rewrite. The hook blocks `gh auth`, write calls through `gh api`, `gh pr merge`, `git credential`, pushes to `main` however the refspec is spelled, and lets network clients and web or MCP tools reach only localhost. A shell running as your user can still read files you can read, so keep tokens out of files on the agent host.
- **The orchestrator's git cannot be turned against it.** It runs git with a minimal environment (no keys), pins `core.fsmonitor` and `core.hooksPath` on the command line, refuses repo config that could run a program or redirect a push (filters, diff drivers, aliases, includes, credential helpers, proxies, URL rewrites, push URLs), and takes each worktree's git dir from the main checkout, refusing a `.git` pointer the agent rewrote.
- **Zero-Touch shipping is locked.** It requires an operator flag, a domain policy that allows it, all eight gates green on the commit being merged (E2E not skipped, E2E passes backed by PNG or JPEG screenshots in that test's own folder), budget left, and green PR checks. Every verdict must also have been produced by the shipping process itself, because `state.json` sits where an agent's shell could rewrite it; so Zero-Touch ships only from `adw_sdlc_zte_iso.py` run in one go, not after `--resume`. The merge happens server-side with `--match-head-commit`, never in your checkout.
- **Lessons need a human.** `/reflect` only stages lessons in `agent/lessons/pending/`; nothing reaches a future prompt until you run `uv run python -m adws.adw_modules.memory approve <slug>`.
- **Budgets.** Cost per run is tracked from Claude Code's own accounting, read from the agent's output pipe rather than a file the agent could edit. Heavy commands are downgraded at 80% of the budget, and agent calls stop at 100%. A run's budget never exceeds `TAC_RUN_BUDGET_USD`, spend never reads lower than what the orchestrator itself recorded, and a negative or unreadable ledger row exhausts the budget.

## Jev typed decisions (advisory only)

Mechanical-class classification calls (`/classify_issue`) try a cheap, schema-validated typed
decision first, via [Jev](https://typesafe.ai) (TypeSafe AI's System One API) — a single
`{model, state, questions}` → `{choice, probabilities, confidence}` round trip instead of a full
agent subprocess. A low-confidence or failed Jev call always falls back to the existing full-agent
command unchanged; Jev never gates a pass/fail decision, a security check, or a ship/merge step.

The same `triage_findings()` helper also re-orders findings for `/redteam` and `/review`, worst
first: `/redteam`'s deterministic scanner findings are sorted by severity before they're written to
the agent's input file, so the agent reads critical/high findings before medium/low; `/review` has
no equivalent pre-existing input, so its own `review_issues` output is sorted (blocker → tech_debt
→ skippable) before it's persisted, so the dashboard and gate detail show the worst issues first.
In both cases this only changes read order — it never adds, drops, or reclassifies a finding, and
never touches a gate's pass/fail verdict. See [`adws/adw_modules/jev.py`](adws/adw_modules/jev.py)
and principle 17 in [00-principles](docs/playbook/00-principles.md).

```bash
# .env
JEV_BACKEND=mock        # default: offline keyword stand-in; answers only in TAC_AGENT_RUNNER=mock runs
JEV_BACKEND=typesafe    # TypeSafe's own endpoint — needs TYPESAFE_API_KEY (console.typesafe.ai/keys)
JEV_BACKEND=openrouter  # OpenRouter's decision endpoint — needs OPENROUTER_API_KEY
JEV_BACKEND=live        # alias: prefers TYPESAFE_API_KEY, then OPENROUTER_API_KEY, whichever is set
```

If a live provider ever has an outage or a bad key, set `JEV_BACKEND=mock` and every workflow that
uses Jev keeps working unchanged — it was always advisory, never load-bearing. With a live backend,
the issue title, body and labels are sent to that provider.

## Playbook

| Doc | Topic |
|---|---|
| [00-principles](docs/playbook/00-principles.md) | TAC operating rules and this toolkit's additions |
| [01-tac-progression](docs/playbook/01-tac-progression.md) | TAC-2 → TAC-8, mapped to files here, and the course defects that were fixed |
| [02-architecture](docs/playbook/02-architecture.md) | layers, a run end to end, state layout, isolation, extension points |
| [03-security-model](docs/playbook/03-security-model.md) | threat model, controls, residual risks |
| [04-zte-readiness](docs/playbook/04-zte-readiness.md) | the ship locks, the graduation ladder, the pre-flight checklist |
| 05-domain-[swe](docs/playbook/05-domain-swe.md) / [devops](docs/playbook/05-domain-devops.md) / [soc](docs/playbook/05-domain-soc.md) / [iam](docs/playbook/05-domain-iam.md) / [mcp-gov](docs/playbook/05-domain-mcp-gov.md) / [gcp-sre](docs/playbook/05-domain-gcp-sre.md) | domain packs |
| [06-advanced-patterns](docs/playbook/06-advanced-patterns.md) | router and budgets, red team, lessons memory, cache: what each is worth |
| [07-operations-runbook](docs/playbook/07-operations-runbook.md) | daily commands, triage, failure table, maintenance |

## Requirements

Python 3.12 with uv, Node 22 with npm, git, the `claude` CLI, and `gh` for the GitHub flow.
Terraform, SIEMs and cloud CLIs are **not** required: the domain packs analyze exported artifacts
(`terraform show -json`, log files, Splunk exports, scanner JSON, IAM exports, MCP manifests).

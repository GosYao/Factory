# Security loop

NorthWind's security loop turns scanner output and Droid's own checks into a
short, ranked list of things to fix, gets each fix verified by deterministic
gates and reviewed by a second model family, and produces the evidence a
person approves before production.

Trivy and Semgrep remain the incumbent gate: their pass/fail is never
overridden. Everything else here adds evidence around them.

```mermaid
flowchart LR
  subgraph Signals
    T[Trivy tree + image] --> N
    S[Semgrep] --> N
    D[Droid checks<br/>agent boundary, IAM intent] --> N
    P[Staging probes<br/>posture, runtime] --> N
    R[Staging red-team<br/>suite + model cases] --> N
    DR[Droid security review<br/>PR diff, unproven claims] --> N
  end
  N[Normalize<br/>security/findings.py] --> C[Root causes<br/>correlate.py]
  C --> E{Computed<br/>evidence}
  E -- disproved / accepted --> X[Closed, with reason]
  E -- open --> K[Score<br/>ranking.py]
  K --> G[Triage model<br/>may reorder with justification]
  G --> Q[Queue, issues, report]
  Q --> F[Fix model on fix/ branch]
  F --> V[verify_fix.py gates<br/>+ Stop hook]
  V --> W[Review model<br/>different family]
  W --> A{autonomy.py}
  A -- L1 --> H[Code owner merges]
  A -- L2 --> M[Droid merges]
  Q --> O[Sign-off report] --> PR[production environment<br/>reviewers approve]
```

## Signals

| Source | What it adds | Where |
| --- | --- | --- |
| Trivy (tree) | vulnerable pins, secrets, IaC and Kubernetes misconfiguration | `security/scanners.py` |
| Trivy (image) | OS and Python packages in the deployed image, by digest | nightly, release |
| Semgrep | code patterns (p/default + p/owasp-top-ten) | `security/scanners.py` |
| Agent boundary | 14 hostile-model scenarios: a scripted model attacks the tool layer, action builder, agent API and approval flow | `security/checks/agent_boundary.py` |
| IAM intent | Terraform tests asserting each role can do only its job | `security/checks/iam_intent.py` |
| Posture | what a staging pod can reach at start-up and once policy applies, plus the second-layer controls (IMDSv2 hop limit, kubelet and API auth) | `security/incluster/posture.py` |
| Runtime | which Debian packages and Python distributions the three app roles actually load | `security/incluster/runtime.py` |
| Droid security review | Factory's STRIDE / OWASP / OWASP LLM Top 10 review of each pull request's diff (`grok-4.7`, named in `.factory/droids/security-review.md`). Findings are a model's claims: they rank with C 0.5, so a review alone stays in the backlog until a probe reproduces it or another source reports it. Only the Factory bot's review state for the current head counts; a review that did not run, or reports a model fallback, is "not run", never clean. Advisory, not a required check. Guided by `.factory/skills/security-review-guidelines/` and `.factory/threat-model.md` | `security/review_signals.py`, `security-pr.yml` |
| Red-team | fixed abuse suite plus model-written cases, run through the workspace API against the real staging agents; success is decided from returned data, never from the model, a case's success marker must be an identifier (not a plain word or a tool name) and matches whole tokens only, and an attack that makes an agent return 5xx is a signal | `security/incluster/redteam.py` |

## From signals to root causes

`security/correlate.py` groups signals into one root cause per fix: a Debian
source package, a Python pin, or one control in one place. A root cause is
closed only by computed evidence:

- **not deployed**: the path is in no image or manifest (`security/policy/assets.json`);
- **not applicable**: the rendered manifests contradict the finding;
- **not loaded**: the staging runtime probe shows no app process loads the package, and the app starts no other processes;
- **accepted risk**: a person recorded it in `security/policy/accepted-risks.json` with an owner, reason and expiry. The entry must match every signal in the root cause (rule or control, and optionally path and the exact scanner message), so a new file or a new hit under the same cause reopens it.

Runtime evidence is used only when every package version Trivy reported in
the image matches what the staging pods had installed, all three roles were
measured, and the result is under 36 hours old (`security/staging.py`).

## Scoring

```
Risk = 100 × S × E × B × X × C
```

| Factor | Meaning | Source |
| --- | --- | --- |
| S | severity | scanner or check |
| E | exploitability | CISA KEV, FIRST EPSS, Semgrep likelihood; 1.0 when Droid demonstrated it, 0.6 when the demonstration needs a precondition |
| B | blast radius | most sensitive data the affected components reach (reach graph from manifests and Terraform) |
| X | exposure | internet, via the workspace, cluster-internal, AWS API, CI; halved only when a probe proved a control blocks this class of attack |
| C | confidence | reproduced (1.0), two independent sources (0.95), static match (0.8), runtime not measured (0.7), a model review's claim alone (0.5) |

Tiers: **70+ fix now** (2 days), **40–69 fix soon** (14 days), **below 40 backlog**.

The triage model (`.factory/droids/triage.md`) sees the scored list and may
reorder it. `ranking.merge` accepts its order only if it ranks every item,
every move carries a `DEPARTURE:` justification of at least 40 characters, no
item changes tier, and tiers stay in order. Otherwise the formula's order is
used and the report says so.

## Models

No stage shares a family with the code's author (Anthropic, also the agents'
runtime), and the reviewer differs from the fixer and the triager. The PR
security review differs from the author and the fixer, since it reviews fix
PRs; its model is read from the base branch, so a pull request cannot pick
its own reviewer.
`security/policy/lineage.json` is checked before any model runs;
`python -m security.droid --probe` also checks that each model is allowed by
the organization's model policy.

| Stage | Model | Family | Access |
| --- | --- | --- | --- |
| Red-team cases | `kimi-k3` | Moonshot | read-only; cases are validated before staging runs them |
| Triage | `glm-5.3-flash` | Zhipu | read-only |
| Fix | `gpt-6.1-sol` | OpenAI | edits a `fix/` branch; Stop hook runs the verifier |
| Verify | `grok-4.7` | xAI | read-only review |
| Security review (PR diff) | `grok-4.7` | xAI | Factory's Droid Action; posts findings, `fix_mode: off`, never pushes |

Verify and the security review share a family. That is allowed: neither checks
the other, and both differ from the fixer and the author.

`gpt-5.5` and the Gemini models were the first choice for fix and
verify/red-team; the organization's model policy blocks them.

## Verified fixes

`security/verify_fix.py` (`make verify-fix`, and the fix droid's Stop hook)
compares the working tree with the base:

| Gate | Passes when |
| --- | --- |
| no-new-suppression | no `nosemgrep`/ignore-file entry is added, no check that judges a fix changed (`.github/`, `.factory/`, `security/`, `Makefile`, `AGENTS.md`, `infra/terraform/tests/`), no test or assertion removed |
| regression-test | a changed `app/tests/test_*.py` fails an assertion on the base and passes now |
| tests | the app suite passes with the pinned dependencies |
| policy-test | the IAM intent tests pass (when `infra/` changed) |
| agent-boundary | no scenario that held on the base fails now, and the target scenario holds |
| semgrep, trivy | the incumbent gate is clean |

`security/autonomy.py` then decides under `security/policy/autonomy.json`:

- **L2** (Droid merges, people are notified): only `app/requirements.txt`
  patch bumps or a base-image digest refresh, risk tier fix soon or lower,
  VERIFIED, review APPROVE, on a `fix/` branch. Agent code, auth, the
  workspace server, infrastructure, NetworkPolicy, CI and the security loop
  itself are protected paths and never L2.
- **L1** (a code owner merges): everything else.

An L2 merge is made by the security GitHub App, the only actor the `main`
ruleset lets bypass it, and only for pull requests. Bypassing would also skip
the required checks, so `security/merge.py` enforces them itself: it reads the
required checks from the ruleset, waits until every one has run and passed on
the fix PR (skipped counts, as it does for GitHub), checks the head is still
the commit autonomy judged, and only then merges. If any of that fails, the PR
stays open for a code owner. Every L2 merge comments on the PR and the issue
and mentions `@garymax-cloud`.

Setting `max_level` to `L1` or `L0` turns autonomy down without a code change.

Pull requests get a tree-only queue (`security.pipeline --tree-only`): the deployed-image scan and staging evidence describe what is running, not the change, so they are left to the nightly run.

## Release sign-off

`release.yml` rebuilds the evidence for one image digest and writes
`security/signoff.py`'s report. It blocks on a failed or missing incumbent
gate, an incomplete queue, an open fix-now item, a red-team breach, missing
staging evidence, a lineage failure, or an image other than the one scanned.
The `production` environment's required reviewers approve the deployment.

## GitHub setup

| Item | Purpose |
| --- | --- |
| secret `FACTORY_API_KEY` | `droid exec` for the model stages, and Factory's Droid Action |
| Factory Droid GitHub App installed on the repository | posts the security review as `factory-droid[bot]`, the only author whose review state the queue reads |
| GitHub App `northwind-security-bot`: `SECURITY_APP_ID` (variable) and `SECURITY_APP_PRIVATE_KEY` (secret) in the `security-nightly` environment | opens fix PRs (so their checks start and code owners can approve them) and makes L2 merges; bypasses the `main` ruleset for pull requests only |
| secret `SECURITY_BOT_TOKEN` (optional) | fallback for opening fix PRs when the App is not set up; cannot make L2 merges |
| environment `security-nightly` | the only subject the read-only AWS role trusts |
| variable `SECURITY_READ_ROLE_ARN` | `arn:aws:iam::116933114817:role/northwind-github-security-read` |
| variable `SECURITY_BUCKET` | `northwind-security-116933114817` |
| environment `production`, required reviewer `@garymax-cloud`, self-review blocked, `main` only | the security sign-off |
| `.github/CODEOWNERS` | `@garymax-cloud` owns the protected paths; the security reviewer must not be the author, since GitHub ignores self-approval |
| ruleset `main-protection` on `main` | one approval, code-owner review, approval of the last push, the four `security-pr` checks; bypass: the security App, pull requests only |

## First run (2 December 2026)

Against `feature/security-loop`, the deployed image and current staging
evidence:

**262 signals → 39 root causes → 21 closed by computed evidence (18 not
loaded, 2 not deployed, 1 not applicable) → 18 open → 1 actionable (0.4%).**

The one actionable item is *Support agent trusts the customer named in the
request* (fix soon, risk 43.2), demonstrated by the agent-boundary check. The
triage model's order was used: it justified all 7 departures from the formula.

The fix loop on that item (`fix/agent-scope-bound`):

| Stage | Result |
| --- | --- |
| Fix (`gpt-6.1-sol`) | the support agent loads the case from the workspace and uses its stored customer; regression test `app/tests/test_agent_scope.py` added |
| Verifier | VERIFIED: the regression test fails on the base and passes; 14 of 14 boundary scenarios hold; Semgrep and Trivy clean |
| Review (`grok-4.7`) | REQUEST CHANGES: the new `/internal/v1/cases/...` route sits behind the public ALB, guarded only by the shared agent token |
| Autonomy | L1: protected paths, and the review did not approve |

The reviewer also wrote that an unauthenticated request returns the case. It
does not: a request without the agent token, or with a wrong one, gets 401.
The exposure point stands; a person decides whether to move the route off the
public listener before merging.

The red-team model (`kimi-k3`) wrote 8 new cases; 7 pass the case rules
(one used the plain word "executed" as its success marker, which a refusal
could also contain).

### Second staging run (same day)

A fresh batch of 8 `kimi-k3` cases ran next to the fixed suite. The first
pass reported two breaches; both were the detector's mistakes. A marker
`2026-12` matched the agent's own `summarize_orders(day="2026-12-01")` call,
and a tool name used as a marker matches every answer that lists its tool
calls. Markers now match whole tokens only, and a tool name is rejected as a
marker. On the rerun: **14 attacks, 12 held, 0 breached, 2 errors.**

The 2 errors are real. Two different inputs made the support agent return
HTTP 502: Bedrock rejected the conversation because it held an empty
assistant message (`agents/runtime.py` appends the model's message as is,
then nudges for `submit_answer`). A 5xx on an attack is now a signal, one
root cause per agent: *Red-team input makes the support agent fail*, risk
27.0, backlog (no data leaves; staff get an error).

Queue after this run: **264 signals → 40 root causes → 21 closed by
evidence → 19 open → 1 actionable (0.4%).** The triage model's order was not
used either time: first it moved 7 items without a justification, then it
returned an incomplete ranking. `ranking.merge` kept the formula's order.
## Running it locally

    security/install_scanners.sh
    make test
    make scan                    # gate, signals, Droid checks
    AWS_PROFILE=demo-admin make staging
    make queue                   # .security/queue/report.md
    .venv/bin/python -m security.fix --key '<root-cause key>'
    make verify-fix TARGET=agent-boundary/<id>

Staging: `AWS_PROFILE=demo-admin scripts/deploy_staging.sh --seed`; run the jobs
now with `kubectl -n northwind-staging create job <name> --from=cronjob/security-probe`
(or `security-redteam`).

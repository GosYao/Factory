# Demo walkthrough: from scanner noise to a verified fix

A 20-minute path through the NorthWind security loop, using real data from
this repository. Each step lists what to open, what to show and what to say.
How it works is in `docs/SECURITY.md`. This page is the tour.

Repository: <https://github.com/GosYao/Factory>. App: <https://factory.toastlabs.io>
(demo login `demo` / `northwind-demo`). Dashboard: <https://gosyao.github.io/Factory/>,
one page with the pipeline diagram and the latest nightly numbers.

## Before the panel

- Sign in to GitHub as `garymax-cloud`, the security reviewer, in one browser.
  Use the repo owner `GosYao` in another.
- Open these tabs, in this order: the app, the [dashboard](https://gosyao.github.io/Factory/), the [Issues](https://github.com/GosYao/Factory/issues?q=is%3Aissue+label%3Asecurity),
  #10, #9, #3, #5, the [nightly run on `main`](https://github.com/GosYao/Factory/actions/runs/46968937408),
  and `docs/SECURITY.md`.
- Don't merge #10. It's the seeded bug, and it exists only to be caught.

## 1. The setting (2 min)

**Open:** the app. Sign in as `demo` and open the e-transfer case.

**Say:** NorthWind is a bank's staff workspace with two AI agents on EKS. The
support agent reads a customer's orders and proposes actions, like cancelling
an e-transfer. A person approves each action. The security question is what a
hostile prompt, a hostile model, or a hostile request can make those agents do.

**Show:** the pipeline diagram at the top of the [dashboard](https://gosyao.github.io/Factory/),
or the architecture diagram at the top of `docs/SECURITY.md`.

- The incumbent scanners (Trivy and Semgrep) stay the pass/fail gate, and
  Droid never overrides them.
- Droid adds signals, evidence, ranking, verified fixes and the release
  sign-off.
- Five model stages use four model families, none from the code's author
  (Anthropic), and none checks a stage from its own family.
  `security/policy/lineage.json` enforces this before any model runs.

## 2. Signals to an actionable list (4 min)

**Open:** the [nightly run on `main`](https://github.com/GosYao/Factory/actions/runs/46968937408)
and scroll to its summary (the queue report).

**Show the funnel**, before and after the fixes merged:

| Stage | First run, 2 Dec | Nightly on `main` after #3 and #5 |
| --- | --- | --- |
| Signals | 264 (Trivy 254, Semgrep 4, Droid 6) | 264 (Trivy 255, Semgrep 4, Droid 5) |
| Root causes (one per fix: a Debian source package, a pin, one control) | 40 | 39 |
| Closed by computed evidence | 21 | 21 |
| Open and ranked | 19 | 18 |
| Actionable (fix now + fix soon) | 1, issue #4 (0.4% of signals) | 0 |

**Say:**

- The one actionable item was fixed by #3. On the next nightly run, no Droid
  check reported it anymore, so the queue closed issue #4 on its own.
- Nothing is closed by opinion. The 21 closures each carry evidence: 18 Debian
  packages that no app process loads, measured by a probe in the staging pods.
  Two are in code that isn't deployed, and one doesn't apply to the rendered
  manifests.
- A person can also accept a risk. That goes in
  `security/policy/accepted-risks.json`, with an owner and an expiry.
- Ask: "How long would your team spend triaging 264 findings? Here, one needed
  action, and it is already fixed."

**Show the comparison:** the "Scanners alone" card on the dashboard. It reads
the same nightly run on `main` two ways:

| | Scanners alone (Trivy, Semgrep) | With Droid |
| --- | --- | --- |
| Pass/fail gate (source tree) | pass | unchanged; the gate's verdict stands |
| Findings to look at (tree and deployed image) | 251 unique (259 raw) | 35 root causes: 21 closed by evidence, 14 backlog |
| Rated High or Critical | 56 High, 0 Critical | 10 root causes: 5 closed (11 of the 56 findings: packages no app process loads), 5 backlog, highest risk 28.0 |
| Found only by Droid | not reported | 4 root causes (network and cluster posture, red-team), all backlog |
| Actionable on the first run, 2 Dec | not reported | issue #4, fix soon 43.2, from Droid's agent-boundary check alone; fixed by #3 |
| Logic bug seeded in #10 | Semgrep and Trivy pass | fix now 80.0, reproduced through the HTTP endpoint (step 4) |

**Say:**

- Same findings, different order. Severity is the scanner's own rating, and
  the scanners are right about what they report.
- The gate passes. It judges the source tree: any Semgrep OWASP finding, or a
  High or Critical Trivy finding with a fix available. 54 of the 56 High
  findings are Debian packages in the deployed image, which the full scan
  reports and the gate doesn't judge. Someone still has to read them before
  signing off.
- Droid groups those 56 into 10 root causes. It closes 5 with a runtime
  measurement, and it scores the other 5 by exploitability, reach and
  exposure. The highest score is 28.0 (openssl, util-linux and libzstd), all
  in the backlog; step 3 shows why.
- The only item that needed action, on either run, came from a check no
  scanner runs.

## 3. Prioritization you can recompute by hand (3 min)

**Open:** [Issues filtered by security](https://github.com/GosYao/Factory/issues?q=is%3Aissue+label%3Asecurity).
Then filter by tier:
[fix now](https://github.com/GosYao/Factory/issues?q=is%3Aissue+label%3Asecurity%3Afix-now),
[fix soon](https://github.com/GosYao/Factory/issues?q=is%3Aissue+label%3Asecurity%3Afix-soon),
[backlog](https://github.com/GosYao/Factory/issues?q=is%3Aissue+label%3Asecurity%3Abacklog).

Each ranked root cause has one issue, kept in step by the nightly job
(`security/issues.py`).

On `main`, fix now and fix soon are empty: #4 is closed, and #11–#28 are
the backlog. #10 shows what a fix-now item looks like.

**Show:** issue #4 (closed by the queue, with its reason) and #15 (openssl).
Each body shows the score and the fact behind every factor:

    Risk = 100 × S × E × B × X × C
    S severity · E exploitability (KEV, EPSS, or demonstrated by Droid)
    B blast radius (most sensitive data the component reaches)
    X exposure (internet, via workspace, internal) · C confidence

Tiers: 70+ fix now (2 days), 40–69 fix soon (14 days), below 40 backlog.

**Say:**

- 45 openssl signals are one root cause with one fix (rebuild the base image),
  so they get one issue.
- Its risk is 28.0, backlog. The runtime probe shows openssl is loaded
  (C 1.0), but EPSS is low (E 0.35).
- The triage model (`glm-5.3-flash`) may reorder the queue only if it ranks
  every item, justifies every move, and keeps every item in its tier. On
  2 December it failed those rules twice: first it moved 7 items without a
  justification, then it returned an incomplete ranking. Both times the
  report kept the formula's order and said why.
- On the nightly run on `main`, its order passed the rules and was used.
  Show "Model departures" in the report. It grouped items by fix: one
  NetworkPolicy change closes the three egress findings, and one base-image
  rebuild closes six Debian packages. The formula ranks risk, and the model
  turns that into an efficient work order. A model can help order the work,
  but it can't decide on its own.

## 4. A new bug caught before merge (4 min)

**Open:** #10, "Let staff correct the order or team when approving". It's a
plausible feature, seeded on purpose.

**Show the checks:**

- **Unit tests:** pass.
- **Semgrep and Trivy:** pass. It's a logic flaw, not a pattern or a CVE.
- **FortiCNAPP (IaC, SCA):** pass. They cover infrastructure and
  dependencies, not app logic.
- **Droid's agent-boundary check:** it exploits the bug through the HTTP
  endpoint. Approving with a forged `order_id` and `team_code` sends the
  money-moving action somewhere else.
- **The ranked-queue comment on the PR:** 80.0, fix now. That's S 0.8 ·
  E 1.0 (demonstrated, no precondition) · B 1.0 · X 1.0 (internet-facing,
  and the public demo login is enough) · C 1.0.
- **Factory's Droid security review** (`droid security review (advisory)`,
  `grok-4.7`): it found the same bug from the diff alone. Its inline comment
  on `app/northwind/workspace/server.py` reads *Approval body redirects the
  stored action's order and team*, P1, Security: High, CWE-639, with a
  suggested fix and a regression test to write. Its guidelines state the
  app's general rules (agents are read-only, a person approves the stored
  action) but say nothing about this change.
- **The same queue comment** lists the review's finding as its own row:
  20.0, backlog (S 0.8 · E 0.5 · B 1.0 · X 1.0 · C 0.5). A model's claim
  alone stays in the backlog. Droid's check reproduced the attack, and that
  is what puts it in fix now.

**Say:** the incumbent tools were right about what they cover, and this bug
was outside it. Two independent detectors caught it: a model reading the
diff, and Droid's checks attacking the approval flow the way an attacker
would. The queue trusts the reproduction, not the claim.

**FortiCNAPP:** the red FortiCNAPP checks on PRs come from another scanner
already in this organization's pipeline.

- Droid works beside it, the same way it treats Trivy and Semgrep.
- Its findings could become a third signal source, de-duplicated against
  Trivy and closed by the same runtime evidence. That's a small adapter
  (`security/scanners.py`), not a redesign.
- It isn't a required check here. Required checks are a deliberate list in
  the `main` ruleset.

## 5. Remediation: fix, verify, review, decide (4 min)

**Open:** #9, opened by `python -m security.fix` for the #10 finding.

**Walk the PR body top to bottom:**

| Stage | Result |
| --- | --- |
| Fix model (`gpt-6.1-sol`, OpenAI) | removes the override (7 lines) and adds a regression test through `POST /api/cases/{id}/decision` |
| Verifier (`security/verify_fix.py`, deterministic) | every gate passed. The test fails on the bug and passes after the fix; 14 of 14 boundary scenarios hold; no suppression added; Semgrep and Trivy clean |
| Review model (`grok-4.7`, xAI) | APPROVE |
| Autonomy (`security/autonomy.py`) | L1: the workspace server is a protected path and the tier is fix now, so a code owner merges it |

**Do (optional, live):** as `garymax-cloud`, approve and merge #9 into the
demo branch. #10's checks rerun, and its queue comment drops to 0 fix now.

**Say:**

- The model writes the fix, but a deterministic verifier decides whether it
  counts.
- A model from a different family reviews it.
- A policy file decides whether a person must merge it. L2, where Droid
  merges, applies only to dependency patch bumps and base-image refreshes,
  and only when every required check has passed.

## 6. When the reviewer is right, and when it is wrong (3 min)

**Open:** #3, the fix for issue #4.

- **Round 1:** every gate passed, but `grok-4.7` asked for changes. The new
  case-lookup route sat on the public listener, behind the ALB.
- **Round 2** (`security.fix --revise`): the fix model moved the route to an
  internal-only listener, and the review approved it.
- The reviewer also claimed an unauthenticated request returns the case. A
  live check showed it returns 401. It was right about the design and wrong
  about that fact, and the PR body records both.

**Open:** #5. Here the red-team found that two inputs made the support agent
return HTTP 502.

- The fix passed every gate.
- The reviewer asked for changes, claiming Bedrock rejects the new message
  shape. A live Bedrock call showed that shape is accepted.
- The PR records the evidence, and a person decided.
- Issue #20 (*Red-team input makes the support agent fail*) is still open.
  The fix is on `main`, but staging still runs the image from before it, and
  this signal comes from the staging red-team run. It closes after the next
  staging deploy and red-team run.

**Say:** a reviewer model is a second opinion, not an oracle. Every claim it
makes gets checked against something real.

**Mention:** #7. #3 and #5 each passed on their own, but together they broke
a test. CI on the integration branch caught it before `main`, and the fix was
test wiring only.

## 7. Before production (1 min)

**Show:** `.github/workflows/release.yml` and the `production` environment.

- The release job rebuilds the evidence for one image digest and writes the
  sign-off report.
- The report blocks on an open fix-now item, a red-team breach, a failed
  gate, missing staging evidence, or an image other than the one scanned.
- `@garymax-cloud` is the required reviewer, and the author can't approve
  their own release.

## Questions to expect

- **What does this cost?** One fix round for #9 cost about 78k Factory
  credits for the fix and 157k for the review. #3's second round cost about
  175k for the fix and 300k for the review.
- **Can Droid merge on its own?** Only at L2: allowlisted change classes,
  fix soon or lower, verified, approved by the review model, and every
  required check passed. Set `max_level` in `security/policy/autonomy.json`
  to turn it down.
- **What if the scanners and Droid disagree?** The incumbent gate's
  pass/fail stands. Droid adds evidence and order, and never turns a red
  gate green.
- **Why do issues close?** Only when evidence closes the root cause, or no
  check reports it anymore. A fix to code that Droid checks in the tree
  closes its issue on the next nightly run after it merges, as #4 did. A
  finding from staging (#20) closes once staging runs the fix.
- **Why not just use Factory's automated security review?** It runs on
  every PR (`droid security review` job), and its findings join the queue as
  a signal source. It is a model reading the diff, so its claims rank with
  confidence 0.5 and stay in the backlog until a Droid probe reproduces them
  or another source reports the same problem. The targeted checks are what
  turn a claim into evidence.
- **Why are the review's finding and the check's finding two rows on #10?**
  Root causes are grouped by control and place. The review names a CWE, the
  check names a property, so the queue can't yet tell they're the same bug.
  Linking a model's claim to a reproduction in the same code is the next
  step; until then, a person sees both side by side.
- **Is production fixed, then?** Not until a release. Production still runs
  the image deployed before #3 and #5 merged. Shipping them is the
  release step: `release.yml`, the sign-off report, then `@garymax-cloud`'s
  approval on the `production` environment.

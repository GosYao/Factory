# Working on NorthWind Bank

These rules bind every agent and person working in this repository, including
the Droid stages in `.factory/droids/` (triage, fix, verify, red-team).

## What runs where

- `app/` is the product: the staff workspace and the support and reporting
  agents. It runs in EKS namespace `northwind` (production, public behind the
  ALB and WAF) and `northwind-staging` (no Ingress, no demo account).
- `security/` is the security loop: scanners, Droid's own checks, correlation,
  ranking, reports and the fix verifier. `security/incluster/` runs only in
  staging. Read `docs/SECURITY.md` before changing it.
- The `drift-lab` namespace and its resources belong to another project. Never
  read its secrets, change it, or point a probe at it.

## Security fixes

- Never add a suppression to turn a check green: no `nosemgrep`, no
  `.semgrepignore`, `.trivyignore` or `trivy.yaml` entries, no weaker scanner
  command, no removed or weakened test or assertion.
- A fix may not change the checks that judge it: `.github/`, `.factory/`,
  `security/`, `Makefile`, `AGENTS.md`, `infra/terraform/tests/`.
- Accepting a risk is a person's decision, recorded in
  `security/policy/accepted-risks.json` with an owner, a reason and an expiry.
- A code fix needs a regression test under `app/tests/` that reproduces the
  exploit through the entry point an attacker would use (the HTTP endpoint when
  there is one) and asserts that the attack's effect does not happen. It must
  fail that assertion on the code before the fix and pass after. Use a
  harmless, observable effect, never a destructive or networked payload.
- `make verify-fix` must report VERIFIED before a fix is called done. Pass the
  rule the fix is for: `make verify-fix TARGET=agent-boundary/<id>`.
- Fix the cause, not the finding. Keep the change small and match the
  surrounding style.

## Evidence and models

- Detection, correlation, scoring and the verifier are deterministic. A model
  may order work and explain evidence; it may not invent findings, close one
  without computed evidence, or decide that a fix is verified.
- No model stage may share a family with the code's author (Anthropic) or with
  the stage it checks. `security/policy/lineage.json` is enforced before any
  model runs.
- Never put credentials, Terraform state or plans, staff passwords or customer
  data in issues, PR comments or reports. Synthetic data only; masked
  references only.

## Commands

    make test          app and security unit tests
    make scan          incumbent gate (Semgrep, Trivy) and the full signal scan
    make queue         signals → ranked queue (.security/queue/report.md)
    make verify-fix    the fix gates for the working tree
    make red-green     the regression test on the base, then on this tree

Install the git hooks once per clone with `pre-commit install`: commits run
the checks in `.pre-commit-config.yaml`, pushes run `make test`.

---
name: security-review-guidelines
description: NorthWind Bank rules for Droid security review. What is in scope, what is accepted, and how to set severity for this codebase.
---

Read `.factory/threat-model.md` first. It maps the entry points, trust
boundaries and data. `AGENTS.md` binds you too.

## Scope

- In scope: `app/` (the workspace, the support and reporting agents, their
  tools and prompts), `deploy/k8s/`, `infra/terraform/`, `app/requirements.txt`,
  and the base image pinned in `scripts/build_image.sh`.
- `security/`, `.factory/` and `.github/` are the security loop and CI.
  Review them for secrets, for CI injection (untrusted pull request or
  comment text reaching a shell or a privileged token), and for anything
  that weakens a check. Attack strings in `security/incluster/suite.jsonl`
  and in tests are fixtures, not vulnerabilities.
- Otherwise `scripts/` is operator tooling run by hand. It does not receive
  untrusted input; do not report command injection there.

## Accepted, do not report

- The public demo account `demo` and its published password. A person
  accepted this in `security/policy/accepted-risks.json`: the account is
  capped, never locks, and sees only synthetic data.
- Synthetic customers, cases and amounts in `app/northwind/synthetic.py`
  and `scripts/seed.py`.

## Severity for this codebase

- **Critical:** an internet caller reads customer orders or the archive
  without a staff session, or runs an approved action without a person's
  approval.
- **High:** a signed-in caller (the public demo account is enough) makes an
  agent read another case's or another customer's data, changes what an
  approved action does or where it goes, or reaches the internal case
  lookup listener (port 8081) from outside the agent pods.
- **High:** IAM or NetworkPolicy changes that let a role or pod reach data
  or networks beyond its job (see the role table in the threat model).
- **Medium:** prompt injection that changes an agent's answer or draft but
  not its tool access or its proposed action.

## Writing findings

- Name the entry point an attacker would use (HTTP route, agent tool, case
  text) and the exact symbols involved.
- Never include credentials, tokens, customer identifiers or account
  numbers in a finding, even synthetic ones. Refer to them by role.
- Do not send requests to https://factory.toastlabs.io or any other running
  system. Reason from the code.

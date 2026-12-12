# NorthWind Bank agent workspace

An internal AI agent console for NorthWind Bank, a fictional Canadian bank.
This repository holds the original static design mockup (`index.html`) and a
working application built from it, deployed on Amazon EKS in `ca-central-1`.

**Try it:** https://factory.toastlabs.io. Sign in with the public demo account
`demo` / `northwind-demo`, or click **Sign in with the demo account**. All
visitors share the same cases, which reset every hour, and each visitor can ask
the agents 15 questions a day.

> NorthWind Bank is fictional. All customers, staff, accounts, and amounts are
> synthetic. This project is not affiliated with any real bank.

![Support agent view](screenshots/01-support-etransfer-en.png)

## The application

Staff sign in, pick a case, and an agent answers it with real tool calls
against DynamoDB and a Claude model on Amazon Bedrock (Canada inference
profile, so prompts stay in `ca-central-1`/`ca-west-1`).

- **Workspace** (`app/northwind/workspace`): the UI and API. Signs staff in,
  stores cases, turns, approvals and the audit trail, and calls the agents. It
  has no access to customer data or to Bedrock.
- **Support agent** and **reporting agent** (`app/northwind/agents`): one
  container image, two deployments, each under its own Kubernetes service
  account and IAM role (EKS Pod Identity). The support role can read only
  `customer-orders`; the reporting role can also read `customer-archive`.
  When the support agent asks for the archive, the denial comes from IAM, and
  the case is handed off instead.
- The agents are read-only. A proposed action (cancel an e-Transfer, reissue a
  card, hand off to Records) waits for a person to approve, decline or hand
  off, and the decision is recorded in the audit trail.
- The access panel is a live check: each agent reports the IAM role it is
  actually running as and probes each dataset, then compares the result with
  the expected baseline.
- English and French throughout, with Canadian amount and date formats.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and
[docs/RUNBOOK.md](docs/RUNBOOK.md) for deploying, testing, adding a DNS name
and TLS, and tearing down. [docs/SECURITY.md](docs/SECURITY.md) covers the
security loop, and [docs/DEMO.md](docs/DEMO.md) is a walkthrough of it. The
[security dashboard](https://gosyao.github.io/Factory/) shows the latest
nightly run on one page; `scripts/build_dashboard.py` regenerates it.

### Layout

| Path | Contents |
| --- | --- |
| `app/` | Python service code, UI assets, unit tests |
| `infra/terraform/` | DynamoDB tables, ECR repository, IAM roles, Pod Identity associations |
| `deploy/k8s/` | Kustomize manifests for the `northwind` namespace |
| `deploy/helm/` | Values for the AWS Load Balancer Controller |
| `scripts/` | Seed data, build the image, deploy, live smoke test |

### Run it locally

Everything runs in one process with in-memory data; only the model call goes
to Bedrock, using your own AWS credentials.

```sh
python3.12 -m venv .venv && .venv/bin/pip install -r app/requirements.txt
cd app && AWS_PROFILE=demo-admin ../.venv/bin/python -m northwind.dev
# open http://127.0.0.1:8080, sign in as atremblay, mokafor or rsingh / northwind-dev
```

Unit tests: `cd app && ../.venv/bin/python -m unittest discover -s tests -t .`

Git hooks: `pip install pre-commit && pre-commit install` once per clone. Each
commit then runs the checks in `.pre-commit-config.yaml` (Python syntax and
undefined names via ruff, YAML/JSON validity, merge markers, private keys,
large files, whitespace), and each push runs `make test`.

## The design mockup

`index.html` is the original clickable mockup. Open it in a browser; it is one
self-contained page with no dependencies and no network calls. Add one of
these to the end of the page address to jump to a view:

| Link | View |
| --- | --- |
| `#case=etransfer` | Support agent, pending Interac e-Transfer |
| `#case=card` | Support agent, late replacement card, French draft reply |
| `#case=closed` | Support agent, access denied |
| `#case=late` | Reporting agent, late card orders by branch |
| `#case=daily&lang=fr` | Reporting agent, daily summary, in French |

![Access denied](screenshots/02-support-access-denied-en.png)

![Reporting agent, late orders](screenshots/03-reporting-late-orders-en.png)

![Reporting agent, daily summary in French](screenshots/04-reporting-daily-fr.png)

## Notes

- The workload names follow the [Drift Lab](https://github.com/GosYao/drift-lab)
  prototype, but NorthWind runs as a separate stack (`northwind` namespace,
  `northwind-*` roles and tables) and does not touch Drift Lab resources.
- The synthetic data treats December 1, 2026 as the business date
  (`NW_BUSINESS_DATE`).
- Interac e-Transfer is a trademark of Interac Corp. It is named here only to
  describe a common Canadian banking request.

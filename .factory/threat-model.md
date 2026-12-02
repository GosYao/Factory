# NorthWind Bank threat model

Used by Droid security review as the attack-surface map. The design is in
`docs/ARCHITECTURE.md`; the security loop is in `docs/SECURITY.md`.

## Assets

| Asset | Where | Who may read it |
| --- | --- | --- |
| Customer orders (e-Transfers, cards) | DynamoDB `northwind-customer-orders` | support and reporting agents, scoped to the open case's customer |
| Customer archive (closed customers) | DynamoDB `northwind-customer-archive` | reporting agent only |
| Cases, turns, approvals, audit trail, sessions | DynamoDB `northwind-workspace` | workspace only |
| Staff passwords | Secrets Manager, scrypt hashes in the workspace table | workspace only |
| Agent bearer token | Kubernetes Secret `northwind-agent-token` | workspace and agents |

All customer data is synthetic, but treat it as real when judging impact.

## Entry points

1. **Internet → workspace (port 8080)** through AWS WAF and the ALB:
   sign-in, the staff UI and `/api/*`. State-changing requests need a session
   cookie and the `X-NW-CSRF` header. The public `demo` account can sign in.
2. **Case text and customer data → agent prompts.** Turn text from staff,
   and data the tools return, reach the model. Treat both as attacker
   controlled (prompt injection).
3. **Workspace → agents (port 8080)** with the bearer token.
4. **Agents → workspace internal listener (port 8081)**,
   `GET /internal/v1/cases/{agent}/{case_id}`: ClusterIP only, NetworkPolicy
   admits only agent pods.
5. **Pull requests and comments → CI** (`.github/workflows/`).

## Trust boundaries and invariants

- The agents are read-only. They propose an action; a person approves,
  declines or hands it off; the workspace then runs the stored proposal. The
  model's text never decides what an action does.
- Each agent resolves the case from the workspace before any tool call and
  ignores caller-supplied customer, title and scope.
- Facts, tiles, flags and the proposed action are built from tool results,
  not from model text.
- IAM, not the agent, decides data access: support reads orders only;
  reporting reads orders and the archive; the workspace reads neither.
- Pods run as non-root with a read-only root filesystem, no service account
  token, and default-deny NetworkPolicy.

## Out of scope

- The `drift-lab` namespace and its resources belong to another project.
- Denial of service by volume is handled by WAF rate limits and the demo
  account's daily caps.

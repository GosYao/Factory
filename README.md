# NorthWind Bank agent workspace (design mockup)

A clickable, static mockup of an internal AI agent console for NorthWind Bank,
a fictional Canadian bank.

> NorthWind Bank is fictional. All customers, staff, accounts, and amounts are
> synthetic. No model, cloud account, or banking system is connected. This
> project is not affiliated with any real bank.

![Support agent view](screenshots/01-support-etransfer-en.png)

## Open it

Download or clone this repository and open `index.html` in a browser. It is
one self-contained page with no dependencies and no network calls.

## What it shows

- Two agents: a support agent for front-line staff, and a reporting agent for
  operations and compliance.
- Every answer lists its sources and the tools the agent called.
- A panel shows what each agent can access: tool, workload, service account,
  IAM role, and datasets.
- The agents are read-only. An approval hands the request to a human team, and
  the agent makes no changes.
- "Access denied" is a normal state. The support agent cannot read the archive
  dataset, so it refuses and hands the request off.
- English and French, with Canadian amount and time formats
  (`$1,250.00 CAD` and `1 250,00 $ CA`).

## What you can click

- Switch between agents and between cases.
- Approve, Decline, or Hand off. Each one updates the queue status and the
  audit trail.
- Copy the draft reply, add a result to the daily summary, or send a flagged
  pattern to compliance.
- Switch between EN and FR.

The message box is disabled on purpose, because nothing is connected to a
model.

## Direct links

Add one of these to the end of the page address:

| Link | View |
| --- | --- |
| `#case=etransfer` | Support agent, pending Interac e-Transfer |
| `#case=card` | Support agent, late replacement card, French draft reply |
| `#case=closed` | Support agent, access denied |
| `#case=late` | Reporting agent, late card orders by branch |
| `#case=daily&lang=fr` | Reporting agent, daily summary, in French |

## More screenshots

![Access denied](screenshots/02-support-access-denied-en.png)

![Reporting agent, late orders](screenshots/03-reporting-late-orders-en.png)

![Reporting agent, daily summary in French](screenshots/04-reporting-daily-fr.png)

## Notes

- The access panel is a static illustration, not a live check. Its names come
  from the [Drift Lab](https://github.com/GosYao/drift-lab) prototype. The
  `summarize_orders` tool and the reporting workload are design proposals.
- The mockup treats December 1, 2026 as today.
- Interac e-Transfer is a trademark of Interac Corp. It is named here only to
  describe a common Canadian banking request.

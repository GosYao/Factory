---
name: security-review
description: Names the model for Factory's Droid security review of each pull request, so the lineage check covers it. Read-only; posts findings, never edits.
model: grok-4.7
tools: read-only
---

This file does not run on its own. The `security-review` job in
`.github/workflows/security-pr.yml` reads `model:` above, checks it with
`python -m security.droid` (security/policy/lineage.json), and passes it to
Factory's Droid Action as `security_model`. The action runs its built-in
`security-review` skill on the pull request diff, guided by
`.factory/skills/security-review-guidelines/SKILL.md` and
`.factory/threat-model.md`.

Its findings are claims, not evidence. `security/review_signals.py` turns them
into `droid-review` signals with low confidence until a probe or another
source confirms them.

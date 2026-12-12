# NorthWind Bank: tests, the security loop, and the fix verifier.
# See AGENTS.md and docs/SECURITY.md.

PY      ?= .venv/bin/python
OUT     ?= .security/out
TARGET  ?=
BASE    ?=
export PATH := $(CURDIR)/.tools/bin:$(HOME)/.local/bin:$(PATH)

.PHONY: test app-test security-test scripts-test ci-timing scan gate signals checks staging queue queue-offline verify-fix red-green policy-test

test: app-test security-test scripts-test

app-test:
	cd app && ../$(PY) -W ignore -m unittest discover -s tests -t .

security-test:
	$(PY) -W ignore -m unittest discover -s security/tests -t .

scripts-test:
	$(PY) -W ignore -m unittest discover -s scripts/tests -t scripts

# Job and step timing of one CI run against recent main runs: make ci-timing RUN=<run id>
ci-timing:
	GH_TOKEN=$${GH_TOKEN:-$$(gh auth token)} $(PY) scripts/ci_timing.py --run-id $(RUN) --repo $${GITHUB_REPOSITORY:-GosYao/factory}

gate:
	$(PY) -m security.scanners --profile gate --out-dir $(OUT) semgrep trivy

signals:
	-$(PY) -m security.scanners --profile signals --out-dir $(OUT) semgrep trivy

# Findings are signals for the queue, not a build failure; the queue reports a check that could not run.
checks:
	-$(PY) -m security.checks.agent_boundary --out $(OUT)/droid-agent-boundary.json
	-$(PY) -m security.checks.iam_intent --out $(OUT)/droid-iam-intent.json

scan: gate signals checks

staging:
	$(PY) -m security.staging --scan-dir $(OUT)

queue:
	$(PY) -m security.pipeline --scan-dir $(OUT)

queue-offline:
	$(PY) -m security.pipeline --scan-dir $(OUT) --offline --no-model

policy-test:
	$(PY) -m security.checks.iam_intent

verify-fix:
	$(PY) -m security.verify_fix $(if $(BASE),--base $(BASE)) $(if $(TARGET),--target $(TARGET))

red-green:
	$(PY) -m security.verify_fix --red-green $(if $(BASE),--base $(BASE))

#!/usr/bin/env python3
"""CI build timing: job and step durations for one workflow run, compared with
the median of recent successful runs of the same workflow and trigger.

Stdlib only, so the ci-timing workflow needs no setup step.

    GH_TOKEN=... scripts/ci_timing.py --repo GosYao/factory --run-id 123 \
        --summary timing.md --out-json timing.json

A job or step is a regression when it is slower than its baseline median by
more than --threshold (a fraction) and by at least --min-seconds. Regressions
are reported as GitHub warning annotations; the command exits 1 on a
regression only with --fail-on-regression.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import urllib.request
from datetime import datetime
from typing import Any

API = "https://api.github.com"


def _ts(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _seconds(start: str | None, end: str | None) -> float | None:
    s, e = _ts(start), _ts(end)
    if s is None or e is None:
        return None
    return max(0.0, (e - s).total_seconds())


def parse_jobs(jobs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Job name -> {seconds, conclusion, steps: {step name: seconds}}.

    Skipped jobs and jobs that never started are left out: their zero duration
    would drag a baseline median down.
    """
    out: dict[str, dict[str, Any]] = {}
    for job in jobs:
        if job.get("conclusion") == "skipped":
            continue
        seconds = _seconds(job.get("started_at"), job.get("completed_at"))
        if seconds is None:
            continue
        steps: dict[str, float] = {}
        for step in job.get("steps") or []:
            if step.get("conclusion") == "skipped":
                continue
            step_seconds = _seconds(step.get("started_at"), step.get("completed_at"))
            if step_seconds is not None:
                # Repeated step names (two checkouts) are summed.
                steps[step["name"]] = steps.get(step["name"], 0.0) + step_seconds
        out[job["name"]] = {"seconds": seconds, "conclusion": job.get("conclusion"), "steps": steps}
    return out


def baseline(history: list[dict[str, dict[str, Any]]]) -> dict[str, dict[str, Any]]:
    """Median job and step seconds across earlier parsed runs."""
    job_samples: dict[str, list[float]] = {}
    step_samples: dict[str, dict[str, list[float]]] = {}
    for run in history:
        for name, job in run.items():
            job_samples.setdefault(name, []).append(job["seconds"])
            for step, seconds in job["steps"].items():
                step_samples.setdefault(name, {}).setdefault(step, []).append(seconds)
    return {
        name: {
            "seconds": statistics.median(samples),
            "samples": len(samples),
            "steps": {s: statistics.median(v) for s, v in step_samples.get(name, {}).items()},
        }
        for name, samples in job_samples.items()
    }


def _is_regression(current: float, base: float | None, threshold: float, min_seconds: float) -> bool:
    if base is None:
        return False
    delta = current - base
    return delta >= min_seconds and delta > base * threshold


def compare(
    current: dict[str, dict[str, Any]],
    base: dict[str, dict[str, Any]],
    threshold: float = 0.25,
    min_seconds: float = 30.0,
) -> dict[str, Any]:
    jobs = []
    regressions = []
    for name, job in current.items():
        b = base.get(name)
        b_seconds = b["seconds"] if b else None
        steps = []
        for step, seconds in job["steps"].items():
            b_step = b["steps"].get(step) if b else None
            slow = _is_regression(seconds, b_step, threshold, min_seconds)
            steps.append({"name": step, "seconds": seconds, "baseline": b_step, "regression": slow})
            if slow:
                regressions.append({"job": name, "step": step, "seconds": seconds, "baseline": b_step})
        slow_job = _is_regression(job["seconds"], b_seconds, threshold, min_seconds)
        if slow_job:
            regressions.append({"job": name, "step": None, "seconds": job["seconds"], "baseline": b_seconds})
        jobs.append({
            "name": name,
            "conclusion": job["conclusion"],
            "seconds": job["seconds"],
            "baseline": b_seconds,
            "baseline_samples": b["samples"] if b else 0,
            "regression": slow_job,
            "steps": sorted(steps, key=lambda s: -s["seconds"]),
        })
    jobs.sort(key=lambda j: -j["seconds"])
    return {"threshold": threshold, "min_seconds": min_seconds, "jobs": jobs, "regressions": regressions}


def _fmt(seconds: float | None) -> str:
    if seconds is None:
        return "–"
    seconds = round(seconds)
    return f"{seconds // 60}m{seconds % 60:02d}s" if seconds >= 60 else f"{seconds}s"


def _short(name: str, width: int = 40) -> str:
    # "Run actions/checkout@<40-char sha>" would otherwise fill the table.
    return name if len(name) <= width else name[: width - 1] + "…"


def _delta(seconds: float, base: float | None) -> str:
    if base is None:
        return "new"
    d = round(seconds - base)
    return f"{'+' if d >= 0 else '-'}{_fmt(abs(d))}"


def render_markdown(report: dict[str, Any], title: str, top_steps: int = 5) -> str:
    lines = [f"## Build timing: {title}", ""]
    wall = report.get("wall_seconds")
    if wall is not None:
        lines += [f"Wall clock {_fmt(wall)} (baseline {_fmt(report.get('wall_baseline'))}).", ""]
    if report["regressions"]:
        lines.append(
            f"**{len(report['regressions'])} regression(s)** "
            f"(> {report['threshold']:.0%} and ≥ {report['min_seconds']:.0f}s over the baseline median):"
        )
        for r in report["regressions"]:
            where = f"{r['job']} › {r['step']}" if r["step"] else r["job"]
            lines.append(f"- {where}: {_fmt(r['seconds'])} vs {_fmt(r['baseline'])}")
        lines.append("")
    else:
        lines += ["No timing regressions against the baseline.", ""]
    lines += ["| Job | Duration | Baseline | Δ | Slowest steps |", "|---|---|---|---|---|"]
    for job in report["jobs"]:
        flag = " ⚠️" if job["regression"] else ""
        slowest = "; ".join(
            f"{_short(s['name'])} {_fmt(s['seconds'])}{' ⚠️' if s['regression'] else ''}"
            for s in job["steps"][:top_steps]
        )
        lines.append(
            f"| {job['name']}{flag} | {_fmt(job['seconds'])} | {_fmt(job['baseline'])} "
            f"(n={job['baseline_samples']}) | {_delta(job['seconds'], job['baseline'])} | {slowest} |"
        )
    return "\n".join(lines) + "\n"


def wall_seconds(run: dict[str, Any]) -> float | None:
    return _seconds(run.get("run_started_at") or run.get("created_at"), run.get("updated_at"))


class GitHub:
    def __init__(self, repo: str, token: str | None):
        self.repo = repo
        self.token = token

    def get(self, path: str) -> Any:
        req = urllib.request.Request(f"{API}/repos/{self.repo}/{path}")
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)

    def run(self, run_id: int) -> dict[str, Any]:
        return self.get(f"actions/runs/{run_id}")

    def jobs(self, run_id: int) -> list[dict[str, Any]]:
        return self.get(f"actions/runs/{run_id}/jobs?per_page=100")["jobs"]

    def history(self, workflow_id: int, event: str, branch: str | None, exclude: int, limit: int) -> list[dict[str, Any]]:
        query = f"event={event}&status=success&per_page={limit + 1}"
        if branch:
            query += f"&branch={branch}"
        runs = self.get(f"actions/workflows/{workflow_id}/runs?{query}")["workflow_runs"]
        return [r for r in runs if r["id"] != exclude][:limit]


def build_report(gh: GitHub, run_id: int, baseline_runs: int, threshold: float, min_seconds: float) -> tuple[dict, str]:
    run = gh.run(run_id)
    current = parse_jobs(gh.jobs(run_id))
    # Pull request runs never happen on the default branch, so their baseline is
    # other pull request runs; everything else compares with default-branch runs.
    event = run.get("event") or ""
    branch = None if event.startswith("pull_request") else run["repository"].get("default_branch") or "main"
    past = gh.history(run["workflow_id"], event, branch, run_id, baseline_runs)
    report = compare(current, baseline([parse_jobs(gh.jobs(r["id"])) for r in past]), threshold, min_seconds)
    walls = [w for w in (wall_seconds(r) for r in past) if w is not None]
    report.update({
        "run_id": run_id,
        "workflow": run.get("name"),
        "event": run.get("event"),
        "head_branch": run.get("head_branch"),
        "head_sha": run.get("head_sha"),
        "conclusion": run.get("conclusion"),
        "wall_seconds": wall_seconds(run),
        "wall_baseline": statistics.median(walls) if walls else None,
        "baseline_run_ids": [r["id"] for r in past],
    })
    title = f"{run.get('name')} #{run.get('run_number')} ({run.get('event')}, {run.get('head_branch')})"
    return report, title


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"), required=not os.environ.get("GITHUB_REPOSITORY"))
    p.add_argument("--run-id", type=int, required=True)
    p.add_argument("--baseline-runs", type=int, default=10, help="earlier successful runs to take the median of")
    p.add_argument("--threshold", type=float, default=0.25, help="fractional slowdown that counts as a regression")
    p.add_argument("--min-seconds", type=float, default=30.0, help="ignore slowdowns smaller than this")
    p.add_argument("--summary", help="write the Markdown report here (e.g. $GITHUB_STEP_SUMMARY)")
    p.add_argument("--out-json", help="write the machine-readable report here")
    p.add_argument("--fail-on-regression", action="store_true")
    args = p.parse_args(argv)

    gh = GitHub(args.repo, os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
    report, title = build_report(gh, args.run_id, args.baseline_runs, args.threshold, args.min_seconds)
    md = render_markdown(report, title)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as f:
            f.write(md)
    else:
        sys.stdout.write(md)
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
    for r in report["regressions"]:
        where = f"{r['job']} › {r['step']}" if r["step"] else r["job"]
        print(f"::warning title=Build slower than baseline::{where}: {_fmt(r['seconds'])} vs median {_fmt(r['baseline'])}")
    return 1 if args.fail_on_regression and report["regressions"] else 0


if __name__ == "__main__":
    sys.exit(main())

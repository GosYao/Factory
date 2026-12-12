"""Run a stage's model through ``droid exec``, after checking model lineage.

Every model stage (red-team, triage, fix, verify) is a custom droid file under
.factory/droids/ that names its model. Before any stage runs, ``lineage``
checks security/policy/lineage.json: no stage may share a model family with
the code's author, and the verifier may not share one with the fixer or the
triager. A model whose family is not listed fails the check; it is never
assumed to be different.

``run`` never raises. When the model cannot answer, the result says why and
the caller falls back to the deterministic output, marked for human review.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Required, TypedDict

ROOT = Path(__file__).resolve().parent.parent
LINEAGE = ROOT / "security" / "policy" / "lineage.json"
TIMEOUT_SECONDS = 900


class Stage(TypedDict, total=False):
    model: Required[str]
    family: Required[str | None]
    file: str
    effort: str | None
    tools: str | None


def load_droid(path: Path) -> tuple[dict[str, str], str]:
    """(frontmatter, instructions) of a custom droid file."""
    match = re.match(r"---\n(.*?)\n---\n(.*)", Path(path).read_text(), re.S)
    if not match:
        raise ValueError(f"{path} has no frontmatter")
    meta: dict[str, str] = {}
    for line in match.group(1).splitlines():
        key, _, value = line.partition(":")
        if value.strip():
            meta[key.strip()] = value.strip()
    return meta, match.group(2).strip()


def family(model: str, families: dict[str, str]) -> str | None:
    model = (model or "").lower()
    for prefix, name in families.items():
        if model.startswith(prefix):
            return name
    return None


def lineage(root: Path = ROOT, overrides: dict[str, str] | None = None) -> tuple[dict[str, Stage], list[str]]:
    """({stage: {model, family}}, problems). Empty problems means every pairing is allowed."""
    policy = json.loads((root / "security" / "policy" / "lineage.json").read_text())
    families = policy["families"]
    stages: dict[str, Stage] = {"author": {"model": "(people and Anthropic models)", "family": policy["author_family"]},
                                "agent_runtime": {"model": "(Bedrock Claude)", "family": policy["agent_runtime_family"]}}
    problems = []
    for stage, file in policy["stages"].items():
        try:
            meta, _ = load_droid(root / file)
        except (OSError, ValueError) as error:
            problems.append(f"{stage}: cannot read {file}: {error}")
            continue
        model = (overrides or {}).get(stage) or meta.get("model", "inherit")
        if model == "inherit":
            problems.append(f"{stage}: {file} must name its model, not inherit one")
        fam = family(model, families)
        if fam is None:
            problems.append(f"{stage}: model {model!r} is not in a known family, so it cannot be shown to differ")
        stages[stage] = {"model": model, "family": fam, "file": file, "effort": meta.get("reasoningEffort"),
                         "tools": meta.get("tools")}
    for a, b in policy["must_differ"]:
        fa, fb = (stages[s]["family"] if s in stages else None for s in (a, b))
        if fa and fb and fa == fb:
            problems.append(f"{a} ({stages[a]['model']}) and {b} ({stages[b]['model']}) are both {fa} models")
    return stages, problems


def binary() -> str | None:
    return shutil.which("droid") or next((p for p in (os.path.expanduser("~/.local/bin/droid"),)
                                          if os.access(p, os.X_OK)), None)


def run(prompt_file: Path, model: str, effort: str | None, cwd: Path, timeout: int = TIMEOUT_SECONDS,
        auto: str | None = None, say: Callable[[str], None] = lambda line: None) -> dict[str, Any]:
    """Run the model on the prompt and report what happened. Read-only unless ``auto`` is given."""
    result: dict[str, Any] = {"ok": False, "text": "", "requested": model, "model": None, "effort": None, "credits": None,
                              "seconds": None, "turns": None, "session": None, "error": "", "tools": []}
    exe = binary()
    if not exe:
        result["error"] = "the droid CLI is not installed"
        return result
    command = [exe, "exec", "--model", model]
    if effort:
        command += ["--reasoning-effort", effort]
    if auto:
        command += ["--auto", auto]
    command += ["--output-format", "stream-json", "-f", str(prompt_file)]
    say("$ droid " + " ".join(command[1:]))
    started = time.monotonic()
    try:
        process = subprocess.Popen(command, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except OSError as error:
        result["error"] = f"droid exec could not start: {error}"
        return result
    expired = threading.Event()

    def stop() -> None:
        expired.set()
        process.kill()

    timer = threading.Timer(timeout, stop)
    timer.start()
    noise = []
    try:
        # stdout=PIPE, so this is never None.
        for line in process.stdout or ():
            try:
                event = json.loads(line)
            except ValueError:
                event = None
            if not isinstance(event, dict):
                if line.strip():
                    noise.append(line.strip())
                continue
            kind = event.get("type")
            if kind == "system" and event.get("subtype") == "init":
                result.update(model=event.get("model"), effort=event.get("reasoning_effort"),
                              session=event.get("session_id"))
                say(f"  model {result['model']} · reasoning {result['effort']}")
            elif kind == "tool_call":
                name = event.get("toolName") or event.get("toolId") or "tool"
                result["tools"].append(name)
            elif kind == "completion":
                result.update(text=event.get("finalText") or "", turns=event.get("numTurns"),
                              credits=(event.get("usage") or {}).get("factory_credits"))
            elif kind == "error":
                noise.append(str(event.get("message") or event))
        code = process.wait()
    finally:
        timer.cancel()
    result["seconds"] = round(time.monotonic() - started)
    if expired.is_set():
        result["error"] = f"the model run timed out after {timeout} seconds"
    elif code != 0:
        blocked = [n for n in noise if "blocked by organization policy" in n.lower()]
        result["error"] = (f"{model} is blocked by the organization's model policy" if blocked else
                           f"droid exec exited {code}" + (": " + noise[-1][:200] if noise else ""))
    elif not result["text"].strip():
        result["error"] = "the model returned no text"
    elif result["model"] and result["model"] != model:
        result["error"] = f"asked for {model} but the run reported {result['model']}"
    else:
        result["ok"] = True
    return result


def describe(run_result: dict[str, Any], stage: str, file: str) -> str:
    named = f"`{run_result['requested']}` (named in `{file}`)"
    if not run_result["ok"]:
        return f"**{stage} model:** {named}. No usable result: {run_result['error']}."
    numbers = [f"{run_result['seconds']} s"]
    if run_result["turns"] is not None:
        numbers.append(f"{run_result['turns']} turns")
    if run_result["credits"] is not None:
        numbers.append(f"{run_result['credits']} Factory credits")
    return f"**{stage} model:** {named}, reasoning `{run_result['effort']}`. {', '.join(numbers)}."


def probe(stages: dict[str, Stage], root: Path = ROOT) -> list[str]:
    """Problems running each stage's model on a one-line prompt (policy blocks, missing CLI, auth)."""
    import tempfile
    problems = []
    with tempfile.TemporaryDirectory() as tmp:
        prompt = Path(tmp) / "probe.md"
        prompt.write_text("Reply with the single word ok.\n")
        for name, info in stages.items():
            if not info.get("file"):
                continue
            r = run(prompt, info["model"], info.get("effort"), Path(tmp), timeout=180)
            if not r["ok"]:
                problems.append(f"{name}: {r['error']}")
    return problems


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Check model lineage, and with --probe that each model runs.")
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args(argv)
    stages, problems = lineage()
    for name, info in stages.items():
        print(f"{name:16} {info['model']:28} {info['family']}")
    if args.probe and not problems:
        problems += probe(stages)
    for p in problems:
        print("PROBLEM: " + p)
    print("lineage: " + ("ok" if not problems else f"{len(problems)} problem(s)"))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())

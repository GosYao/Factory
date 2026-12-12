import unittest

import ci_timing


def job(name, start, end, steps=(), conclusion="success"):
    return {
        "name": name,
        "conclusion": conclusion,
        "started_at": start,
        "completed_at": end,
        "steps": [
            {"name": n, "started_at": s, "completed_at": e, "conclusion": c}
            for n, s, e, c in steps
        ],
    }


T = "2026-12-08T16:{}Z"


class ParseJobsTest(unittest.TestCase):
    def test_durations_and_repeated_step_names(self):
        parsed = ci_timing.parse_jobs([
            job("gate", T.format("46:20"), T.format("47:00"), [
                ("checkout", T.format("46:20"), T.format("46:22"), "success"),
                ("checkout", T.format("46:22"), T.format("46:25"), "success"),
                ("setup", T.format("46:25"), T.format("46:55"), "success"),
            ]),
        ])
        self.assertEqual(parsed["gate"]["seconds"], 40)
        self.assertEqual(parsed["gate"]["steps"], {"checkout": 5, "setup": 30})

    def test_skipped_and_unstarted_jobs_are_left_out(self):
        parsed = ci_timing.parse_jobs([
            job("verify-fix", T.format("46:17"), T.format("46:17"), conclusion="skipped"),
            job("queued", None, None, conclusion=None),
            job("gate", T.format("46:00"), T.format("46:10"), [
                ("optional", T.format("46:00"), T.format("46:00"), "skipped"),
            ]),
        ])
        self.assertEqual(list(parsed), ["gate"])
        self.assertEqual(parsed["gate"]["steps"], {})


class CompareTest(unittest.TestCase):
    def history(self, *seconds):
        return [{"gate": {"seconds": s, "conclusion": "success", "steps": {"setup": s - 10}}} for s in seconds]

    def test_baseline_is_the_median(self):
        base = ci_timing.baseline(self.history(40, 45, 400))
        self.assertEqual(base["gate"]["seconds"], 45)
        self.assertEqual(base["gate"]["steps"]["setup"], 35)
        self.assertEqual(base["gate"]["samples"], 3)

    def test_slowdown_over_threshold_and_floor_is_a_regression(self):
        base = ci_timing.baseline(self.history(100, 100, 100))
        current = {"gate": {"seconds": 160, "conclusion": "success", "steps": {"setup": 150}}}
        report = ci_timing.compare(current, base, threshold=0.25, min_seconds=30)
        where = {(r["job"], r["step"]) for r in report["regressions"]}
        self.assertEqual(where, {("gate", None), ("gate", "setup")})
        self.assertTrue(report["jobs"][0]["regression"])

    def test_small_absolute_slowdown_is_noise(self):
        # +50% but only +10s: under the floor.
        base = ci_timing.baseline(self.history(20, 20))
        current = {"gate": {"seconds": 30, "conclusion": "success", "steps": {"setup": 20}}}
        self.assertEqual(ci_timing.compare(current, base, 0.25, 30)["regressions"], [])

    def test_large_job_under_threshold_is_not_a_regression(self):
        # +40s on a 10-minute job is under 25%.
        base = ci_timing.baseline(self.history(600))
        current = {"gate": {"seconds": 640, "conclusion": "success", "steps": {}}}
        self.assertEqual(ci_timing.compare(current, base, 0.25, 30)["regressions"], [])

    def test_new_job_has_no_baseline(self):
        current = {"new": {"seconds": 900, "conclusion": "success", "steps": {"x": 900}}}
        report = ci_timing.compare(current, {}, 0.25, 30)
        self.assertEqual(report["regressions"], [])
        self.assertIsNone(report["jobs"][0]["baseline"])
        self.assertIn("| new | 15m00s | – (n=0) | new |", ci_timing.render_markdown(report, "t"))


class RenderTest(unittest.TestCase):
    def test_markdown_lists_regressions_and_slowest_steps_first(self):
        report = ci_timing.compare(
            {"gate": {"seconds": 200, "conclusion": "success", "steps": {"setup": 150, "make gate": 40}}},
            ci_timing.baseline([{"gate": {"seconds": 100, "conclusion": "success", "steps": {"setup": 60, "make gate": 35}}}]),
        )
        md = ci_timing.render_markdown(report, "security-pr #1")
        self.assertIn("## Build timing: security-pr #1", md)
        self.assertIn("**2 regression(s)**", md)
        self.assertIn("- gate › setup: 2m30s vs 1m00s", md)
        self.assertIn("| gate ⚠️ | 3m20s | 1m40s (n=1) | +1m40s | setup 2m30s ⚠️; make gate 40s |", md)


class BuildReportTest(unittest.TestCase):
    def test_excludes_the_current_run_from_its_own_baseline(self):
        jobs = {
            7: [job("gate", T.format("00:00"), T.format("03:00"))],
            5: [job("gate", T.format("00:00"), T.format("01:00"))],
            4: [job("gate", T.format("00:00"), T.format("01:10"))],
        }

        class FakeGitHub:
            def run(self, run_id):
                return {"id": run_id, "workflow_id": 9, "name": "security-pr", "run_number": 3,
                        "event": "pull_request", "head_branch": "feat/x", "head_sha": "abc",
                        "conclusion": "success", "repository": {"default_branch": "main"},
                        "run_started_at": T.format("00:00"), "updated_at": T.format("03:30")}

            def jobs(self, run_id):
                return jobs[run_id]

            def history(self, workflow_id, event, branch, exclude, limit):
                self.args = (workflow_id, event, branch, exclude, limit)
                runs = [{"id": i, "run_started_at": T.format("00:00"), "updated_at": T.format("01:20")} for i in (7, 5, 4)]
                return [r for r in runs if r["id"] != exclude][:limit]

        gh = FakeGitHub()
        report, title = ci_timing.build_report(gh, 7, 10, 0.25, 30)
        # A pull request run is compared with other pull request runs, not main.
        self.assertEqual(gh.args, (9, "pull_request", None, 7, 10))
        self.assertEqual(report["baseline_run_ids"], [5, 4])
        self.assertEqual(report["jobs"][0]["baseline"], 65)
        self.assertEqual(report["wall_seconds"], 210)
        self.assertEqual(report["wall_baseline"], 80)
        self.assertEqual(len(report["regressions"]), 1)
        self.assertEqual(title, "security-pr #3 (pull_request, feat/x)")


    def test_scheduled_run_is_compared_with_default_branch_runs(self):
        class FakeGitHub:
            def run(self, run_id):
                return {"id": run_id, "workflow_id": 2, "event": "schedule", "repository": {"default_branch": "main"}}

            def jobs(self, run_id):
                return []

            def history(self, *args):
                self.args = args
                return []

        gh = FakeGitHub()
        report, _ = ci_timing.build_report(gh, 1, 5, 0.25, 30)
        self.assertEqual(gh.args, (2, "schedule", "main", 1, 5))
        self.assertIsNone(report["wall_baseline"])

    def test_long_step_names_are_shortened_in_the_table(self):
        name = "Run actions/checkout@" + "f" * 40
        report = ci_timing.compare({"gate": {"seconds": 5, "conclusion": "success", "steps": {name: 5}}}, {})
        md = ci_timing.render_markdown(report, "t")
        self.assertNotIn(name, md)
        self.assertIn("Run actions/checkout@" + "f" * 18 + "…", md)


if __name__ == "__main__":
    unittest.main()

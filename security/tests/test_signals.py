"""Signals, grouping and evidence: the deterministic half of the queue."""
import json
import shutil
import tempfile
import unittest
from datetime import date
from pathlib import Path
from typing import Any, ClassVar

from security import correlate, findings, reach
from security.correlate import ACCEPTED, DISPROVED, OPEN, RootCause
from security.findings import Signal

ROOT = Path(__file__).resolve().parents[2]


def vuln(cve: str, pkg: str, src: str, severity: str = "HIGH", fixed: str = "") -> Signal:
    return Signal(source="trivy", rule=cve, severity=severity, kind="vuln-os", title=cve, package=pkg,
                  installed="1.0", fixed=fixed, source_package=src, origin="image:sha256:x")


def graph(images_pinned: bool = True) -> reach.Graph:
    g = reach.Graph()
    g.workloads = {"workspace": reach.Workload("workspace", "Deployment", "workspace", {}, ["x@sha256:1"])}
    g.internet = ["workspace"]
    g.edge_controls = {"waf": True, "tls": True, "images_pinned": images_pinned}
    g.direct_data = {"workspace": ["workspace-table"]}
    return g


class Fingerprint(unittest.TestCase):
    def test_line_moves_keep_the_id(self) -> None:
        a = Signal(source="semgrep", rule="r", severity="HIGH", kind="code", title="t", path="app/x.py", line=3)
        b = Signal(source="semgrep", rule="r", severity="HIGH", kind="code", title="t", path="app/x.py", line=90)
        self.assertEqual(a.id, b.id)

    def test_same_cve_in_two_targets_is_one_signal(self) -> None:
        a = Signal(source="trivy", rule="CVE-1", severity="HIGH", kind="vuln-lang", title="t", package="Jinja2",
                   path="app/requirements.txt")
        b = Signal(source="trivy", rule="CVE-1", severity="HIGH", kind="vuln-lang", title="t", package="jinja2",
                   origin="image:sha256:x")
        self.assertEqual(a.id, b.id)

    def test_unknown_kind_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            Signal(source="droid", rule="r", severity="HIGH", kind="opinion", title="t")

    def test_trivy_source_package_comes_from_the_package_list(self) -> None:
        payload = {"Results": [{"Target": "img", "Class": "os-pkgs",
                                "Packages": [{"ID": "libssl3t64@3", "Identifier": {"UID": "u1"}, "SrcName": "openssl"}],
                                "Vulnerabilities": [{"VulnerabilityID": "CVE-9", "PkgName": "libssl3t64",
                                                     "PkgIdentifier": {"UID": "u1"}, "Severity": "HIGH"}]}]}
        [s] = findings.from_trivy(payload, origin="image:sha256:x")
        self.assertEqual(s.source_package, "openssl")


class Grouping(unittest.TestCase):
    def test_one_root_cause_per_debian_source_package(self) -> None:
        signals = [vuln("CVE-1", "libssl3t64", "openssl"), vuln("CVE-1", "openssl", "openssl"),
                   vuln("CVE-2", "libc6", "glibc")]
        causes = correlate.group(signals, graph())
        self.assertEqual(sorted(c.control for c in causes), ["debian:glibc", "debian:openssl"])

    def test_trivy_and_semgrep_on_one_control_in_one_directory_are_one_cause(self) -> None:
        t = Signal(source="trivy", rule="AWS-0025", severity="HIGH", kind="misconfig", title="t",
                   path="infra/terraform/modules/environment/main.tf", line=1)
        s = Signal(source="semgrep", severity="MEDIUM", kind="misconfig", title="t",
                   rule="terraform.aws.security.aws-dynamodb-table-unencrypted.aws-dynamodb-table-unencrypted",
                   path="infra/terraform/modules/environment/main.tf", line=9)
        [cause] = correlate.group([t, s], graph())
        self.assertEqual(cause.sources, ["semgrep", "trivy"])
        self.assertEqual(cause.severity, "HIGH")


class Evidence(unittest.TestCase):
    def run_evidence(self, signals: list[Signal], runtime: dict[str, Any] | None = None, g: reach.Graph | None = None,
                     today: date = date(2026, 12, 2)) -> list[RootCause]:
        g = g or graph()
        causes = correlate.group(signals, g)
        correlate.apply_evidence(causes, g, runtime, today=today)
        return causes

    def test_path_in_no_image_is_not_deployed(self) -> None:
        s = Signal(source="semgrep", rule="r", severity="HIGH", kind="code", title="t", path="app/tests/test_x.py")
        [c] = self.run_evidence([s])
        self.assertEqual(c.status, DISPROVED)
        self.assertIn("not deployed", c.reason)

    def test_latest_tag_is_disproved_only_when_rendered_images_are_pinned(self) -> None:
        s = Signal(source="trivy", rule="KSV-0013", severity="MEDIUM", kind="misconfig", title="t",
                   path="deploy/k8s/workspace.yaml")
        self.assertEqual(self.run_evidence([s])[0].status, DISPROVED)
        self.assertEqual(self.run_evidence([s], g=graph(images_pinned=False))[0].status, OPEN)

    def test_os_package_not_loaded_is_disproved_with_a_probe_and_open_without(self) -> None:
        s = vuln("CVE-3", "bsdutils", "util-linux")
        self.assertEqual(self.run_evidence([s])[0].status, OPEN)
        probe = {"loaded_os_packages": ["libc6", "libssl3t64"], "imported_python_dists": [], "note": "probe"}
        [c] = self.run_evidence([s], runtime=probe)
        self.assertEqual(c.status, DISPROVED)
        self.assertIn("not loaded at runtime", c.reason)

    def test_os_package_loaded_stays_open_with_the_fact(self) -> None:
        probe = {"loaded_os_packages": ["libssl3t64"], "imported_python_dists": []}
        [c] = self.run_evidence([vuln("CVE-4", "libssl3t64", "openssl")], runtime=probe)
        self.assertEqual(c.status, OPEN)
        self.assertTrue(any(f.startswith("loaded by") for f in c.facts))

    def test_app_that_spawns_processes_never_gets_not_loaded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app" / "northwind").mkdir(parents=True)
            (root / "app" / "northwind" / "x.py").write_text("import subprocess\n")
            g = graph()
            causes = correlate.group([vuln("CVE-5", "bsdutils", "util-linux")], g)
            correlate.apply_evidence(causes, g, {"loaded_os_packages": []}, root=root)
            self.assertEqual(causes[0].status, OPEN)

    def test_accepted_risk_applies_until_it_expires(self) -> None:
        s = Signal(source="droid", rule="demo-credentials-published", severity="MEDIUM", kind="secret",
                   title="t", path="app/northwind/synthetic.py")
        self.assertEqual(self.run_evidence([s])[0].status, ACCEPTED)
        self.assertEqual(self.run_evidence([s], today=date(2027, 4, 1))[0].status, OPEN)

    def configmap_hit(self, path: str = "deploy/k8s/base.yaml",
                      keys: str = '"LOG_LEVEL", "NW_DEMO_SITE_DAILY"') -> Signal:
        return Signal(source="trivy", rule="KSV-01010", severity="MEDIUM", kind="misconfig",
                      title="ConfigMap with sensitive content", path=path,
                      message=f"ConfigMap 'northwind-config' in 'northwind' namespace stores sensitive contents "
                              f"in key(s) or value(s) '{{{keys}}}'")

    def test_accepted_configmap_hit_is_accepted(self) -> None:
        [c] = self.run_evidence([self.configmap_hit()])
        self.assertEqual(c.status, ACCEPTED)

    def test_acceptance_does_not_cover_a_new_key_in_the_same_configmap(self) -> None:
        [c] = self.run_evidence([self.configmap_hit(keys='"DB_PASSWORD", "LOG_LEVEL", "NW_DEMO_SITE_DAILY"')])
        self.assertEqual(c.status, OPEN)

    def test_acceptance_does_not_cover_another_file_grouped_into_the_same_cause(self) -> None:
        [c] = self.run_evidence([self.configmap_hit(), self.configmap_hit(path="deploy/k8s/workspace.yaml")])
        self.assertEqual(c.key, "trivy:KSV-01010|deploy/k8s")
        self.assertEqual(c.status, OPEN)


class ReachGraph(unittest.TestCase):
    g: ClassVar[reach.Graph]

    @classmethod
    def setUpClass(cls) -> None:
        if not shutil.which("kubectl"):
            raise unittest.SkipTest("kubectl is needed to render the manifests")
        cls.g = reach.build(ROOT)

    def test_only_the_workspace_is_internet_facing(self) -> None:
        self.assertEqual(self.g.internet, ["workspace"])

    def test_support_agent_cannot_reach_the_archive(self) -> None:
        self.assertNotIn("customer-archive", self.g.direct_data["support-agent"])
        self.assertIn("customer-archive", self.g.direct_data["reporting-agent"])

    def test_nothing_is_unmodelled(self) -> None:
        self.assertEqual(self.g.unknown, [])


if __name__ == "__main__":
    unittest.main()

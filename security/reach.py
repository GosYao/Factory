"""Reach graph: what each NorthWind component is exposed to and what data it can reach.

Computed from the repository, never inferred by a model:

  internet -> Ingress (ALB, WAF) -> Service -> workload        (rendered manifests)
  workload -> workload                                          (NetworkPolicy)
  workload -> service account -> Pod Identity role -> tables    (Terraform source)

A construct this module does not model is reported in ``unknown`` and the
ranking treats the affected component as fully exposed. Nothing is guessed.
This reads source; the nightly job compares it with live IAM separately.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
K8S = "deploy/k8s"
MODULE = "infra/terraform/modules/environment/main.tf"
TABLE_DATA = {"orders": "customer-orders", "archive": "customer-archive", "workspace": "workspace-table"}


@dataclass
class Workload:
    name: str
    kind: str
    service_account: str
    labels: dict[str, str]
    images: list[str]


@dataclass
class Graph:
    workloads: dict[str, Workload] = field(default_factory=dict)
    internet: list[str] = field(default_factory=list)          # workloads an Ingress sends traffic to
    edge_controls: dict[str, Any] = field(default_factory=dict)          # waf, tls, inbound cidrs, host
    edges: list[tuple[str, str, int]] = field(default_factory=list)
    direct_data: dict[str, list[str]] = field(default_factory=dict)
    unknown: list[str] = field(default_factory=list)
    facts: list[str] = field(default_factory=list)

    def exposure(self, component: str) -> str:
        if component in self.internet:
            return "internet"
        callers = [src for src, dst, _ in self.edges if dst == component]
        if any(c in self.internet for c in callers):
            return "via-workspace"
        if component in self.workloads:
            return "cluster-internal"
        return ""

    def reachable_data(self, component: str) -> list[str]:
        seen, todo, data = {component}, [component], set()
        while todo:
            node = todo.pop()
            data.update(self.direct_data.get(node, []))
            for src, dst, _ in self.edges:
                if src == node and dst not in seen:
                    seen.add(dst)
                    todo.append(dst)
        return sorted(data)

    def chains(self, component: str) -> list[str]:
        """Human-readable paths from the internet through this component to data."""
        out = []
        prefix = []
        if component in self.internet:
            prefix = ["internet", self.edge_label()]
        else:
            for src, dst, _ in self.edges:
                if dst == component and src in self.internet:
                    prefix = ["internet", self.edge_label(), src]
        path = prefix + [component]
        for data in self.direct_data.get(component, []):
            out.append(" → ".join(path + [data]))
        for src, dst, _ in self.edges:
            if src == component:
                for data in self.direct_data.get(dst, []):
                    out.append(" → ".join(path + [dst, data]))
        return out

    def edge_label(self) -> str:
        parts = ["ALB"]
        if self.edge_controls.get("waf"):
            parts.append("WAF")
        if self.edge_controls.get("tls"):
            parts.append("TLS")
        return parts[0] + (" (" + ", ".join(parts[1:]) + ")" if len(parts) > 1 else "")

    def to_dict(self) -> dict[str, Any]:
        comps = sorted(set(self.workloads) | set(self.direct_data))
        return {
            "workloads": {n: {"kind": w.kind, "service_account": w.service_account, "images": w.images}
                          for n, w in self.workloads.items()},
            "internet": self.internet, "edge_controls": self.edge_controls,
            "edges": [list(e) for e in self.edges],
            "components": {c: {"exposure": self.exposure(c), "data": self.reachable_data(c),
                               "chains": self.chains(c)} for c in comps},
            "unknown": self.unknown, "facts": self.facts,
        }


# ------------------------------------------------------------------ manifests

def render(root: Path, path: str = K8S, unrestricted: bool = False) -> tuple[list[dict[str, Any]], str]:
    """The manifests kubectl would apply, and how they were obtained."""
    kubectl = shutil.which("kubectl")
    if kubectl:
        command = [kubectl, "kustomize", str(root / path)]
        if unrestricted:
            command.insert(2, "--load-restrictor=LoadRestrictionsNone")
        done = subprocess.run(command, capture_output=True, text=True, timeout=120)
        if done.returncode == 0:
            return [d for d in yaml.safe_load_all(done.stdout) if d], "rendered by kubectl kustomize"
    docs = []
    kust = yaml.safe_load((root / path / "kustomization.yaml").read_text())
    for name in kust.get("resources", []):
        file = root / path / name
        if file.is_file():
            docs += [d for d in yaml.safe_load_all(file.read_text()) if d]
    return docs, "read from the files kustomization.yaml lists (kubectl not available; image pins not applied)"


def pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    kind = doc.get("kind")
    template: dict[str, Any] | None = None
    if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
        template = doc["spec"]["template"]
    elif kind == "CronJob":
        template = doc["spec"]["jobTemplate"]["spec"]["template"]
    return template


def matches(selector: dict[str, Any] | None, labels: dict[str, str]) -> bool:
    if selector is None:
        return False
    if selector.get("matchExpressions"):
        return False
    return all(labels.get(k) == v for k, v in (selector.get("matchLabels") or {}).items())


def port_allowed(rule: dict[str, Any], port: int) -> bool:
    ports = rule.get("ports")
    if not ports:
        return True
    return any(p.get("port") in (port, None) for p in ports)


def allowed(policies: list[dict[str, Any]], namespace: str, src: Workload, dst: Workload, port: int, graph: Graph) -> bool:
    def selects(policy: dict[str, Any], wl: Workload, direction: str) -> bool:
        types = policy["spec"].get("policyTypes") or ["Ingress"]
        return direction in types and matches(policy["spec"].get("podSelector", {}), wl.labels)

    def peer_ok(peer: dict[str, Any], wl: Workload) -> bool:
        if "ipBlock" in peer:
            return False
        if "namespaceSelector" in peer:
            ns_sel = peer["namespaceSelector"].get("matchLabels") or {}
            if ns_sel and ns_sel.get("kubernetes.io/metadata.name") != namespace:
                return False
            if not ns_sel and peer["namespaceSelector"]:
                graph.unknown.append("a NetworkPolicy namespaceSelector this module does not model")
                return False
        return matches(peer.get("podSelector", {}), wl.labels)

    egress = [p for p in policies if selects(p, src, "Egress")]
    if egress and not any(port_allowed(r, port) and any(peer_ok(peer, dst) for peer in r.get("to", []))
                          for p in egress for r in p["spec"].get("egress") or []):
        return False
    ingress = [p for p in policies if selects(p, dst, "Ingress")]
    if ingress and not any(port_allowed(r, port) and any(peer_ok(peer, src) for peer in r.get("from", []))
                           for p in ingress for r in p["spec"].get("ingress") or []):
        return False
    return True


# ------------------------------------------------------------------ terraform

def block(text: str, start: int, open_char: str = "{", close_char: str = "}") -> str:
    depth, i = 0, start
    while i < len(text):
        if text[i] == open_char:
            depth += 1
        elif text[i] == close_char:
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
        i += 1
    raise ValueError("unbalanced block")


def entries(body: str) -> dict[str, str]:
    """Top-level ``key = value`` entries of an HCL object body (value text kept raw)."""
    out, i = {}, 1
    pattern = re.compile(r"\s*([A-Za-z0-9_-]+)\s*=\s*")
    while i < len(body) - 1:
        m = pattern.match(body, i)
        if not m:
            i += 1
            continue
        key, j = m.group(1), m.end()
        if body[j] in "[{":
            value = block(body, j, body[j], "]" if body[j] == "[" else "}")
        else:
            end = body.find("\n", j)
            value = body[j:end if end >= 0 else len(body)]
        out[key] = value
        i = j + len(value)
    return out


def terraform_reach(root: Path, graph: Graph) -> None:
    text = (root / MODULE).read_text()
    m = re.search(r"^\s*policies\s*=\s*\{", text, re.M)
    w = re.search(r"^\s*workloads\s*=\s*\{", text, re.M)
    if not m or not w:
        graph.unknown.append(f"{MODULE}: no local.policies or local.workloads to read")
        return
    policies = entries(block(text, m.end() - 1))
    bindings = entries(block(text, w.end() - 1))
    bedrock = "bedrock_statement" in text
    for key, value in policies.items():
        tables = sorted({TABLE_DATA[t] for t in re.findall(r"aws_dynamodb_table\.(\w+)\.arn", value)
                         if t in TABLE_DATA})
        unknown_refs = set(re.findall(r"aws_dynamodb_table\.(\w+)\.arn", value)) - set(TABLE_DATA)
        if unknown_refs:
            graph.unknown.append(f"{MODULE}: policy for {key} names tables this module does not map: "
                                 + ", ".join(sorted(unknown_refs)))
        if re.search(r'"\*"|Resource\s*=\s*"\*"', value):
            graph.unknown.append(f"{MODULE}: policy for {key} has a wildcard resource")
        if bedrock and "local.bedrock_statement" in value:
            tables.append("bedrock")
        graph.direct_data[key] = sorted(tables)
        sa = re.search(r'service_account\s*=\s*"([^"]+)"', bindings.get(key, ""))
        graph.facts.append(f"Terraform binds service account {sa.group(1) if sa else '?'} to role "
                           f"<prefix>-{key}, which can read: {', '.join(tables) or 'nothing'}")
        if not sa:
            graph.unknown.append(f"{MODULE}: no service account binding for {key}")


# ------------------------------------------------------------------ build

def build(root: Path = ROOT) -> Graph:
    graph = Graph()
    docs, how = render(root)
    graph.facts.append(f"Kubernetes manifests {how}")
    namespace = next((d["metadata"]["name"] for d in docs if d.get("kind") == "Namespace"), "northwind")
    for doc in docs:
        spec = pod_spec(doc)
        if spec is None:
            continue
        labels = spec.get("metadata", {}).get("labels", {})
        name = labels.get("app.kubernetes.io/name") or doc["metadata"]["name"]
        containers = spec["spec"].get("containers", []) + spec["spec"].get("initContainers", [])
        graph.workloads[name] = Workload(name, doc["kind"], spec["spec"].get("serviceAccountName", "default"),
                                         labels, [c.get("image", "") for c in containers])
    services = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "Service"}
    policies = [d for d in docs if d.get("kind") == "NetworkPolicy"]
    for ing in (d for d in docs if d.get("kind") == "Ingress"):
        notes = ing["metadata"].get("annotations", {})
        graph.edge_controls = {
            "waf": bool(notes.get("alb.ingress.kubernetes.io/wafv2-acl-arn")),
            "tls": "HTTPS" in notes.get("alb.ingress.kubernetes.io/listen-ports", ""),
            "scheme": notes.get("alb.ingress.kubernetes.io/scheme", "internal"),
            "inbound_cidrs": notes.get("alb.ingress.kubernetes.io/inbound-cidrs", ""),
            "hosts": [r.get("host") for r in ing["spec"].get("rules", [])],
        }
        if graph.edge_controls["scheme"] != "internet-facing":
            continue
        for rule in ing["spec"].get("rules", []):
            for p in rule.get("http", {}).get("paths", []):
                svc = services.get(p["backend"]["service"]["name"])
                if not svc:
                    graph.unknown.append(f"Ingress backend {p['backend']['service']['name']} has no Service")
                    continue
                for wl in graph.workloads.values():
                    if matches({"matchLabels": svc["spec"].get("selector", {})}, wl.labels):
                        if wl.name not in graph.internet:
                            graph.internet.append(wl.name)
    for svc in services.values():
        targets = [wl for wl in graph.workloads.values()
                   if matches({"matchLabels": svc["spec"].get("selector", {})}, wl.labels)]
        for port in svc["spec"].get("ports", []):
            for dst in targets:
                for src in graph.workloads.values():
                    if src.name != dst.name and allowed(policies, namespace, src, dst, port["port"], graph):
                        graph.edges.append((src.name, dst.name, port["port"]))
    pinned = all("@sha256:" in img for wl in graph.workloads.values() for img in wl.images)
    graph.facts.append("every rendered workload image is pinned by digest" if pinned
                       else "some rendered workload images are not pinned by digest")
    graph.edge_controls["images_pinned"] = pinned
    terraform_reach(root, graph)
    # reset-cases runs as the workspace service account.
    for wl in graph.workloads.values():
        if wl.name not in graph.direct_data and wl.service_account in graph.direct_data:
            graph.direct_data[wl.name] = graph.direct_data[wl.service_account]
    return graph


def main() -> None:
    print(json.dumps(build().to_dict(), indent=2))


if __name__ == "__main__":
    main()

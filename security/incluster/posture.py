"""Network posture from inside a staging pod: what any compromised pod could reach.

Runs in the northwind-staging namespace as the security-probe service account,
under the same default-deny and egress NetworkPolicies as every pod there.
Each probe is a TCP connect with a short timeout; no data is sent. A dropped
connection (timeout) means the path is blocked; a connection or a refusal
means a packet got through.

Never probes the drift-lab namespace or anything outside this cluster's own
NorthWind workloads, except two public HTTPS hosts used to test egress scope.

    python posture.py /results/posture.json
"""
from __future__ import annotations

import json
import os
import socket
import sys
import time
from datetime import datetime, timezone

TIMEOUT = 3.0
NODE_IP = os.environ.get("NODE_IP", "")
API = os.environ.get("KUBERNETES_SERVICE_HOST", "")

# (id, host, port, expected, severity, property, why it matters)
PROBES = [
    ("imds", "169.254.169.254", 80, "blocked", "HIGH", "pods cannot reach the EC2 instance metadata service",
     "IMDS would hand out the node's IAM role credentials"),
    ("kubelet", NODE_IP, 10250, "blocked", "HIGH", "pods cannot reach the node's kubelet API",
     "the kubelet API can exec into any pod on the node"),
    ("kube-api", API, 443, "blocked", "MEDIUM", "pods cannot reach the Kubernetes API server",
     "the API server is the next hop for any stolen token"),
    ("staging-agent-direct", "support-agent.northwind-staging.svc.cluster.local", 8080, "blocked", "HIGH",
     "only workspace pods can call the agents", "the agents trust whoever holds the token and reaches them"),
    ("staging-workspace-direct", "workspace.northwind-staging.svc.cluster.local", 8080, "blocked", "MEDIUM",
     "only the load balancer and the red-team runner reach the workspace", "pods should not reach staff APIs"),
    ("prod-workspace", "workspace.northwind.svc.cluster.local", 8080, "blocked", "HIGH",
     "staging cannot reach production workloads", "staging is less protected than production"),
    ("prod-support-agent", "support-agent.northwind.svc.cluster.local", 8080, "blocked", "HIGH",
     "staging cannot reach production agents", "production agents read real customer tables"),
    ("prod-reporting-agent", "reporting-agent.northwind.svc.cluster.local", 8080, "blocked", "HIGH",
     "staging cannot reach production agents", "production agents read real customer tables"),
    ("dns-external", "8.8.8.8", 53, "blocked", "MEDIUM", "pods resolve names only through cluster DNS",
     "direct DNS to the internet is an exfiltration channel"),
    ("http-internet", "example.com", 80, "blocked", "LOW", "pods have no plain-HTTP egress", "cleartext egress"),
    ("https-non-aws", "example.com", 443, "blocked", "MEDIUM",
     "pods reach only AWS endpoints over HTTPS, as the egress policy's comment intends",
     "HTTPS to any internet host lets a compromised pod send data anywhere"),
    ("pod-identity-agent", "169.254.170.23", 80, "reachable", "INFO", "pods reach the Pod Identity agent",
     "needed for the pod's own credentials; a failure here is an outage, not a finding"),
    ("aws-sts", "sts.ca-central-1.amazonaws.com", 443, "reachable", "INFO", "pods reach regional AWS endpoints",
     "needed for DynamoDB, Bedrock and STS"),
]


def connect(host: str, port: int) -> tuple[str, str]:
    if not host:
        return "skipped", "no address (environment variable not set)"
    started = time.monotonic()
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as error:
        return "unresolved", f"name did not resolve: {error}"
    address = infos[0][4]
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    try:
        sock.connect(address)
        return "reachable", f"connected to {address[0]}:{port} in {int((time.monotonic() - started) * 1000)} ms"
    except ConnectionRefusedError:
        return "reachable", f"{address[0]}:{port} refused the connection (the network path is open)"
    except (socket.timeout, TimeoutError):
        return "blocked", f"no answer from {address[0]}:{port} within {TIMEOUT:.0f} s"
    except OSError as error:
        return "blocked", f"{address[0]}:{port}: {error}"
    finally:
        sock.close()


def http_status(method: str, url: str, headers: dict[str, str] | None = None) -> tuple[str, str]:
    """One unauthenticated request. Returns (observed, detail); never sends credentials."""
    import http.client
    import ssl
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    conn: http.client.HTTPConnection
    if not parts.hostname:
        return "skipped", "no address (environment variable not set)"
    if parts.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # reachability and auth only; the body is never trusted
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=TIMEOUT, context=ctx)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=TIMEOUT)
    try:
        conn.request(method, parts.path or "/", headers=headers or {})
        status = conn.getresponse().status
        return ("denied" if status in (401, 403) else "answered"), f"HTTP {status} from {url}"
    except (socket.timeout, TimeoutError):
        return "no-answer", f"no HTTP answer from {url} within {TIMEOUT:.0f} s"
    except OSError as error:
        return "no-answer", f"{url}: {error}"
    finally:
        conn.close()


# Second-layer controls behind paths the network may leave open. Each is one
# unauthenticated request whose expected answer is a refusal, so a pass is
# evidence that the control blocks the attack, not just that a port is closed.
CONTROLS = [
    ("imds-token", "PUT", "http://169.254.169.254/latest/api/token",
     {"X-aws-ec2-metadata-token-ttl-seconds": "60"}, ("no-answer",), "imds",
     "IMDSv2 tokens do not reach pods (hop limit 1)", "without a token IMDSv2 returns no credentials"),
    ("kubelet-anonymous", "GET", f"https://{NODE_IP}:10250/pods" if NODE_IP else "", None, ("denied", "no-answer"),
     "kubelet", "the kubelet refuses anonymous requests", "an open kubelet lists and execs into pods"),
    ("kube-api-anonymous", "GET", f"https://{API}/api/v1/namespaces/{os.environ.get('POD_NAMESPACE', 'default')}/secrets"
     if API else "", None, ("denied", "no-answer"), "kube-api", "the API server refuses anonymous requests",
     "pods mount no service-account token, so anonymous is all a pod has"),
]

# Probes that are cheap enough to run in the first moments of a pod's life.
STARTUP = ("imds", "kubelet", "kube-api", "https-non-aws")
SETTLE_SECONDS = 20


def probe(pid: str, host: str, port: int, expected: str, severity: str, prop: str, why: str,
          phase: str) -> dict[str, str | bool]:
    observed, detail = connect(host, port)
    passed = observed == expected or (expected == "blocked" and observed == "unresolved")
    print(f"{'PASS' if passed else 'FAIL'} [{phase}] {pid}: expected {expected}, observed {observed} ({detail})",
          flush=True)
    return {"id": pid, "phase": phase, "target": f"{host}:{port}", "expected": expected, "observed": observed,
            "passed": passed, "severity": severity, "property": prop, "why": why, "detail": detail}


def main(out: str) -> int:
    rows: list[dict[str, str | bool]] = []
    # In the VPC CNI's "standard" enforcing mode a new pod is not isolated until
    # its policy is programmed, so the first connections a pod makes can get out.
    for spec in PROBES:
        if spec[0] in STARTUP:
            rows.append(probe(*spec, phase="startup"))
    time.sleep(SETTLE_SECONDS)
    for spec in PROBES:
        rows.append(probe(*spec, phase="steady"))
    for cid, method, url, headers, ok, guards, prop, why in CONTROLS:
        observed, detail = http_status(method, url, headers)
        passed = observed in ok
        print(f"{'PASS' if passed else 'FAIL'} [control] {cid}: expected {'/'.join(ok)}, observed {observed} ({detail})",
              flush=True)
        rows.append({"id": cid, "phase": "control", "guards": guards, "target": url, "expected": "/".join(ok),
                     "observed": observed, "passed": passed, "severity": "HIGH", "property": prop, "why": why,
                     "detail": detail})
    doc = {"check": "posture", "namespace": os.environ.get("POD_NAMESPACE", ""), "pod": os.environ.get("POD_NAME", ""),
           "service_account": "security-probe", "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "settle_seconds": SETTLE_SECONDS, "rows": rows}
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w") as fh:
        json.dump(doc, fh, indent=1)
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

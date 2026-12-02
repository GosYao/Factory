# Runbook

Commands assume `AWS_PROFILE=demo-admin AWS_REGION=ca-central-1`, a kube
context for the `drift-lab` cluster, and `terraform`, `helm`, `kubectl` and
`crane` on `PATH`. No Docker is needed.

## First deployment

1. **AWS resources.** State lives in the `northwind-116933114817-tfstate` bucket.

   ```sh
   cd infra/terraform && terraform init && terraform plan -out tfplan && terraform apply tfplan
   ```

2. **AWS Load Balancer Controller** (once per cluster; the IAM role comes from step 1).

   ```sh
   helm repo add eks https://aws.github.io/eks-charts
   helm upgrade --install aws-load-balancer-controller eks/aws-load-balancer-controller \
     --version 3.7.0 -n kube-system -f deploy/helm/aws-load-balancer-controller-values.yaml --wait
   ```

3. **Seed data and staff accounts.**

   ```sh
   .venv/bin/python scripts/seed.py --data --workspace
   ```

4. **Build and deploy.** The build prints `repo@sha256:...`; pass it to the
   deploy script, which records the digest in `deploy/k8s/kustomization.yaml`.

   ```sh
   image=$(scripts/build_image.sh)
   scripts/deploy.sh "$image"
   ```

   The script prints the ALB address when it is ready. The app is served at
   `https://factory.toastlabs.io` (see "DNS name and TLS").

## Signing in

Staff passwords are in Secrets Manager. To read one:

```sh
aws secretsmanager get-secret-value --secret-id northwind/staff-initial-credentials \
  --query SecretString --output text | python3 -c 'import json,sys; print(json.load(sys.stdin)["rsingh"])'
```

`atremblay` sees the support agent, `mokafor` the reporting agent, `rsingh`
both. Rotate with `scripts/seed.py --workspace --rotate-passwords`.

## Live check

```sh
scripts/seed.py --workspace --reset-cases
.venv/bin/python scripts/smoke_test.py https://factory.toastlabs.io
scripts/seed.py --workspace --reset-cases   # give the demo fresh cases again
```

The smoke test signs in as each user, runs all five cases against the live
agents, approves and hands off actions, checks the IAM denial and the access
panel, and checks sign-in protections. It must run from an allow-listed address.

## Changing who can reach it

Edit `alb.ingress.kubernetes.io/inbound-cidrs` in `deploy/k8s/ingress.yaml`
and run `kubectl apply -k deploy/k8s`. The controller updates the ALB security
group within a minute.

## DNS name and TLS

The workspace is served at `https://factory.toastlabs.io`. DNS for
toastlabs.io is hosted at Spaceship, not Route 53, so its records are managed
by hand there:

| Record | Purpose |
| --- | --- |
| `factory` CNAME to the ALB hostname | Points the name at the load balancer |
| `_601d7c80….factory` CNAME to `….acm-validations.aws.` | ACM validation. Keep it, ACM uses it to renew |

`terraform output certificate_validation` prints the exact validation record.

- The certificate (`aws_acm_certificate.workspace`, ECDSA P-256) is in
  `infra/terraform/main.tf`; its ARN is set in `deploy/k8s/ingress.yaml`.
- The ALB listens on 443 with `ELBSecurityPolicy-TLS13-1-2-Res-2021-06`
  (TLS 1.2 and 1.3) and redirects port 80 to HTTPS. Only the host
  `factory.toastlabs.io` is routed; other names, including the raw ALB
  hostname, get a 404.
- `NW_COOKIE_SECURE: "true"` marks the session cookie `Secure` and sends HSTS.
- If the ALB is ever recreated (for example after `kubectl delete -k`), its
  hostname changes: update the `factory` CNAME.

To use a different name, set `domain_name` in Terraform, apply, add the new
validation record, wait for `ISSUED`, then update the certificate ARN and host
in `ingress.yaml` and apply.

Cognito (or the bank's IdP through Cognito) can now replace the built-in
accounts with ALB authentication.

## Rotating the agent token

```sh
kubectl -n northwind delete secret northwind-agent-token
scripts/deploy.sh
kubectl -n northwind rollout restart deploy/workspace deploy/support-agent deploy/reporting-agent
```

## Troubleshooting

- **The agent did not respond.** Check `kubectl -n northwind logs deploy/workspace`.
  A `ConnectTimeout` to an agent usually means a NetworkPolicy change: the VPC
  CNI adds a Service's ClusterIP to an egress rule only when the peer selector
  matches the Service selector exactly (`kubectl -n northwind get policyendpoints -o yaml`).
- **Access panel shows drift.** The agent's observed IAM access differs from
  the baseline in `agents/server.py`. Compare the role policy in Terraform with
  what is deployed (`terraform plan`).
- **ALB returns 502/504.** Check target health in the `k8s-northwin-workspac-*`
  target group and the `workspace-from-alb` NetworkPolicy.

## Tear down

```sh
kubectl delete -k deploy/k8s            # removes the ALB too; wait for it to go
helm -n kube-system uninstall aws-load-balancer-controller
cd infra/terraform && terraform destroy
aws secretsmanager delete-secret --secret-id northwind/staff-initial-credentials
```

The ECR repository must be empty before `terraform destroy` can remove it.

# GRC Engineering Compliance-as-Code

This repository is a **$0-friendly compliance pipeline** for a financial-services risk team. It turns three well-known control catalogues into checks that run automatically on every change, and it keeps tamper-evident evidence of what passed, what failed, and what still needs a live AWS review.

The catalogues are:

- **NIST Cybersecurity Framework (CSF) 2.0** — the outcome language used by many boards and supervisors
- **NIST SP 800-53 Revision 5** — the detailed control catalogue behind those outcomes
- **ISO/IEC 27001:2022 Annex A** — the information-security control set used in certification
- **CIS Amazon Web Services Foundations Benchmark v3.0.0** — the AWS-specific technical baseline those frameworks map onto

The live target is AWS account `351559384905` in `eu-north-1`. GitHub Actions never stores AWS access keys. It assumes `arn:aws:iam::351559384905:role/github-actions-grc-role` with OpenID Connect (OIDC).

This pipeline does **not** apply Terraform to the account. The default branch validates infrastructure-as-code, runs policy tests, and (on `main`, the daily schedule, and manual runs) scans the live account. That keeps the demo inexpensive: no NAT gateways, no customer-managed KMS keys, and no always-on compute.

## Four-layer architecture

Think of the pipeline as four layers that a risk practitioner can explain without reading the code.

### Layer 1 — Infrastructure as Code

`terraform/` holds the only AWS objects this baseline manages:

- a private, versioned, encrypted S3 bucket for compliance evidence
- a second private bucket for S3 access logs
- the account IAM password policy (minimum length 14, complexity, 24-password reuse prevention, 90-day maximum age)

Every evidence bucket carries the mandatory tags `Owner`, `Environment`, and `DataClassification`. Public access is fully blocked. Bucket policies deny requests that do not use TLS. Encryption uses SSE-S3 (AES256), which AWS provides at no extra key-management charge.

The intentionally insecure sample lives at `terraform/examples/non_compliant_s3.tf.example`. Terraform does not load `.example` files.

### Layer 2 — Framework crosswalk

`frameworks/nist-iso-cis-mapping.yaml` is the traceability matrix. Each of the ten foundational controls records:

- a stable `control_id` (`GRC-01` … `GRC-10`)
- NIST CSF 2.0 subcategory IDs
- NIST SP 800-53 Rev 5 control IDs
- ISO/IEC 27001:2022 Annex A control IDs
- the CIS AWS Foundations v3.0 control ID
- the exact Checkov check IDs and OPA rule names used **before** merge
- the exact Prowler check IDs used **after** merge, against the live account

The ten controls are: root/IAM MFA, IAM password policy, S3 public access block, S3 encryption, S3 TLS-only transport, CloudTrail multi-Region logging, KMS key rotation, default VPC security-group restriction, EBS encryption by default, and least-privilege keyless CI/CD.

Some of those controls (root MFA, CloudTrail, KMS rotation, default security groups, EBS default encryption) are **account settings**, not objects this $0 Terraform creates. For those, the scorecard correctly shows **not-evaluated** on the preventive gate, and Prowler supplies the live result.

### Layer 3 — Preventive pull-request gate

On every pull request, push to `main`, daily schedule, and manual run, GitHub Actions job `preventive-iac-gate`:

1. checks Terraform formatting, initialises without a remote backend, and validates the configuration
2. runs **Checkov** against `terraform/`
3. runs **OPA** unit tests, then evaluates the same Rego rules against the Terraform inventory
4. writes a NIST/ISO/CIS scorecard and a SHA-256 evidence manifest

A failed Checkov or OPA result fails the job. That is the control: non-compliant infrastructure does not merge.

### Layer 4 — Detective live scan and tamper-evident evidence

Job `detective-aws-prowler-scan` runs only on push to `main`, the daily `07:00 UTC` schedule, and `workflow_dispatch`. It does **not** run on pull requests, so untrusted fork code never receives AWS credentials.

The job assumes the OIDC role, then runs **Prowler** for CIS 3.0, ISO 27001:2022, and NIST CSF 2.0 across IAM, S3, CloudTrail, KMS, and EC2. Findings are uploaded even when Prowler exits non-zero, because an auditor needs the finding list, not a silent failure.

`scripts/generate_evidence_report.py` writes:

- `evidence/compliance-scorecard.md`
- `evidence/compliance-scorecard.json`
- `evidence/evidence-manifest.sha256`

The manifest records a SHA-256 hash and UTC timestamp for every evidence file. If a file is edited after the run, the hash no longer matches.

## How keyless GitHub OIDC works

Static AWS access keys in GitHub secrets are long-lived credentials. If a log, fork, or compromised workflow leaks them, an attacker can keep using them until someone rotates the keys.

OIDC replaces that pattern:

1. GitHub Actions requests a short-lived identity token for this workflow run (`permissions: id-token: write`).
2. AWS IAM trusts GitHub's OIDC issuer (`token.actions.githubusercontent.com`) for this repository.
3. The workflow calls `sts:AssumeRoleWithWebIdentity` on `arn:aws:iam::351559384905:role/github-actions-grc-role`.
4. AWS returns temporary credentials that expire with the job.
5. Prowler uses those credentials to **read** security configuration. No access key ID or secret access key is stored in this repository or in GitHub.

The IAM role should trust only this repository (and, if you want, only `main` plus the workflow name). Attach a read-only audit policy such as `SecurityAudit`, plus any extra Prowler read permissions your account requires. Do not attach `AdministratorAccess`.

If the role trust policy or permissions are incomplete, the detective job fails at the AWS authentication step. The preventive gate still runs, because it does not need AWS.

## How to test the preventive gate

The default Terraform is written to pass the gate. To watch the gate fail:

1. Create a branch from `main`.
2. Copy the insecure example into the Terraform directory so the scanners load it:

   ```bash
   git checkout -b test/noncompliant-s3
   cp terraform/examples/non_compliant_s3.tf.example terraform/non_compliant_s3.tf
   git add terraform/non_compliant_s3.tf
   git commit -m "test: introduce a public unencrypted S3 bucket"
   git push -u origin test/noncompliant-s3
   ```

3. Open a pull request into `main`.
4. Open the **Preventive IaC gate** check. Checkov should fail public-ACL, encryption, public-access-block, and related S3 checks. OPA should deny the bucket for missing public access block, missing encryption, missing TLS policy, and missing `Owner` / `DataClassification` tags.
5. Close the pull request without merging, and delete the test branch.

Do **not** apply the insecure example. It exists only to prove the gate.

## Where Amazon Bedrock can sit later

A future Amazon Bedrock step can read the scorecard, the Checkov JSON, and the Prowler HTML/CSV and write a plain-English summary for a risk committee: which NIST CSF outcomes moved, which ISO Annex A controls have open findings, and what changed since yesterday.

That summary is commentary. **Checkov, OPA, and Prowler still own the pass/fail decision.** A model must not be allowed to mark a failed public bucket as acceptable, skip a deny rule, or rewrite evidence hashes. Keep Bedrock after the deterministic jobs, give it read-only access to the uploaded artifacts, and store its narrative beside the scorecard as an additional exhibit.

## Local verification

```bash
# Terraform
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate

# Policy tests
opa test policies/opa/ -v

# Scorecard (Checkov JSON is optional)
python3 scripts/generate_evidence_report.py
```

## Repository map

| Path | Purpose |
| --- | --- |
| `frameworks/nist-iso-cis-mapping.yaml` | Ten-control crosswalk |
| `terraform/` | Compliant, $0-friendly IaC |
| `terraform/examples/non_compliant_s3.tf.example` | Intentional failure case |
| `policies/opa/` | Rego rules and unit tests |
| `scripts/generate_evidence_report.py` | Scorecard and SHA-256 manifest |
| `scripts/terraform_to_opa_input.py` | Converts Terraform inventory into OPA input |
| `.github/workflows/grc-compliance-pipeline.yml` | Preventive and detective jobs |

## What this baseline does not do

- It does not create CloudTrail, customer-managed KMS keys, VPCs, or EBS defaults. Those remain detective controls until you choose to manage them as code.
- It does not store secrets. Account ID and role ARN are identifiers, not credentials.
- It does not treat an AI summary as an audit opinion.

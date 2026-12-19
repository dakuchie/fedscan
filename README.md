# FedScan

[![CI](https://github.com/dakuchie/fedscan/actions/workflows/ci.yml/badge.svg)](https://github.com/dakuchie/fedscan/actions/workflows/ci.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.23446362.svg)](https://doi.org/10.5281/zenodo.23446362)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Python 3.10–3.14](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)

FedScan is a static analyzer for **OpenID Connect (OIDC) workload identity federation trust conditions** in infrastructure as code. It finds CI/CD-to-cloud trust policies that let tokens from the wrong tenant, repository, branch or pull request obtain cloud credentials.

It accompanies the article *Trusting the Pipeline: A Census of OIDC Workload Identity Federation Flaws in Human- and LLM-Written Infrastructure Across AWS, Azure and Google Cloud* (David Akuchie, submitted to *Computers & Security*). Version 0.3.0 produces every number in the article.

## What it checks

| Cloud | Infrastructure code covered |
|---|---|
| AWS IAM | `aws_iam_role` (`jsonencode`, heredoc, `file()`), `data "aws_iam_policy_document"` (including `dynamic` conditions), `terraform-aws-modules/iam//modules/iam-github-oidc-role`, CloudFormation/SAM `AWS::IAM::Role` |
| Microsoft Entra ID | `azurerm_federated_identity_credential`, `azuread_application_federated_identity_credential`, `azuread_application_flexible_federated_identity_credential` |
| Google Cloud | `google_iam_workload_identity_pool_provider`, together with `principalSet://` IAM members and `attribute_mapping` |

Supported issuers: GitHub Actions (shared and enterprise issuers, including immutable subjects), GitLab.com, HCP Terraform, Buildkite, CircleCI and Bitbucket. Kubernetes service-account federation and Cognito are recognised and reported as out of scope.

## Install and use

```bash
git clone https://github.com/dakuchie/fedscan && cd fedscan
pip install -e ".[dev]"
pytest                                        # 72 tests
fedscan scan path/to/repo                     # human-readable report
fedscan scan path/to/repo --format sarif      # GitHub code scanning
fedscan scan path/to/repo --fail-on high      # use as a CI gate (exit code 1)
fedscan taxonomy                              # list flaw classes
```

## Flaw taxonomy

Eleven flaw classes, plus U for bindings that cannot be decided statically.

| Code | Name | Default severity |
|---|---|---|
| T1 | Missing subject constraint | critical |
| T2 | Wildcard tenant (`repo:*`) | critical |
| T3 | Tenant-prefix confusion (`repo:acme*` also matches `acme-evil`) | critical |
| T4 | Only attacker-controlled claims constrained (branch, workflow name) | critical |
| T5 | Only `job_workflow_ref` pinned | high |
| S1 | Any repository of the owner (`repo:acme/*`) | medium |
| S2 | Any branch, environment or `pull_request` of a repository | low / medium |
| H1 | `…IfExists` / `ForAllValues` operator | low |
| H2 | No audience condition (AWS) | info |
| H3 | Tenant pinned by renameable names, or immutable-subject IDs wildcarded | low |
| H4 | Non-functional condition (wildcard under `StringEquals`, claim key of another issuer, argument the IaC tool rejects) | info |
| U | Undecidable statically (unresolved variables) | info |

Severity depends on context:
- If the issuer URL embeds the tenant (CircleCI, Bitbucket), T-class findings drop to medium.
- On Google Cloud, a T-class finding drops to low when every IAM binding on the pool pins a tenant attribute.
- A tenant-boundary finding that holds only under an overridable variable default is reported as *potential*, not confirmed.

## Reproducing the study

The `pipeline/` folder holds the pilot measurement pipeline (Sourcegraph and GitHub code search discovery, batched IaC retrieval, scan and statistics), and `data/bindings.csv` is the pilot's pseudonymised binding-level dataset.

The census pipeline, the census dataset, the LLM study and the validation packs that the article describes will be added to this repository and to the Zenodo archive once coordinated disclosure to the affected projects is complete. See `ETHICS.md` for the no-exploitation and disclosure protocol.

```bash
pip install -r pipeline/requirements.txt
python pipeline/collect.py search --out data/candidates.jsonl          # needs GITHUB_TOKEN (read-only)
python pipeline/github_fetch.py --candidates data/candidates.jsonl --dest data/gh_repos
python pipeline/collect.py scan --dest data/gh_repos --out data/scan.jsonl
python pipeline/analyze.py --scan data/scan.jsonl --meta data/gh_repos/repos.csv --out results
```

## Changes

See [`CHANGELOG.md`](CHANGELOG.md).

## Limitations

- FedScan is static only, and resolution is best-effort: it covers locals, tfvars and defaults, provider and pool references, module inputs and `jsonencode`.
- Protections created outside infrastructure code cannot be seen. One example is IAM bindings that application code adds at run time.
- Bicep/ARM, Pulumi and CDK source are not covered.

## Contributing and security

Bug reports, false positives and false negatives are welcome as issues; see [`CONTRIBUTING.md`](CONTRIBUTING.md). To report a vulnerability in FedScan itself, see [`SECURITY.md`](SECURITY.md).

## Citation

If you use FedScan or its dataset, please cite the software ([`CITATION.cff`](CITATION.cff), or the "Cite this repository" button) and the accompanying article. Every release is archived on Zenodo under the concept DOI [10.5281/zenodo.23446362](https://doi.org/10.5281/zenodo.23446362), which always resolves to the latest version.

## License

Apache-2.0.

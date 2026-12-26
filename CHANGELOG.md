# Changelog

## 0.3.0 (9 December 2026)

The article's census results (RQ1-RQ4) and the LLM scoring (RQ5) are produced with this version. It merges
the census branch (0.2.0, used for the first GitHub census scan in October 2026) with the 0.1.x line used for
the Sourcegraph pilot and the LLM study, so one analyser now produces every number in the article.

### From the census branch (0.2.0)

- **Default-dependent values.** Values taken from Terraform variable defaults (not set in a `.tfvars` file) and
  CloudFormation parameter defaults are marked during resolution. `default_dependent` is set on the binding, so
  a tenant-boundary finding that holds only under an overridable default is reported as *potential*, not
  confirmed. The issuer URL is exempt (it is not a claim condition).
- **Non-functional conditions (H4, widened).** An AWS condition on a claim key of a different issuer (a typo,
  or a key copied from another platform) is never present in the token, so the statement can never be
  satisfied; a literal `Federated` principal that is not an OIDC provider ARN makes AWS reject the policy.
  Both are reported as H4 and no T/S verdict is given.
- **Issuer recognition.** AWS global key prefixes (`aws:`, `sts:`) and SSM parameter names are no longer taken
  as issuers; the issuer then falls back to the one named in the claim keys.
- **Operator blocks built by expressions** (`StringEquals = merge(...)`) make the condition unresolved (U),
  never "no condition".
- **Google Cloud IAM members** that are not recognisable `principal://`/`principalSet://` identifiers make the
  IAM layer unknown (potential, rated high) rather than pool-wide (critical); a visibly pool-wide member
  still makes the binding critical.
- CloudFormation parameters of type `AWS::SSM::Parameter::Value<...>` are not resolved to their default (the
  default is a parameter *name*).

### New in 0.3.0

- **Arguments the IaC tool rejects.** A Google provider that places `attribute_mapping` or `attribute_condition`
  inside its `oidc {}` block cannot be applied; the binding is non-functional (H4) and gets no T/S verdict.
- **Immutable subjects with literal IDs.** `repo:*@<owner-id>/*@<repo-id>:...` wildcards only the names; the
  platform-assigned owner ID pins the tenant, so it is no longer reported as a wildcard tenant (T2).
- **Template placeholders.** A tenant prefix containing characters that no account name can contain
  (`repo:<your-github>*`) matches nobody and is no longer reported as prefix confusion (T3).
- **Tenant attributes.** Google IAM members on an `attribute.group` (or similar) mapped from a tenant claim pin
  the tenant.
- Values carrying the internal default marker are normalised before issuer lookup (regression from the merge).

### Kept from 0.1.x

All 0.1.1 and 0.1.2 resolution fixes (list variables, `for`-expression IAM members, CloudFormation
`Fn::Join`/`Fn::Select`/`Fn::Split`, `trimprefix`/`trimsuffix`/`replace`, condition entries outside an operator
block, GitLab namespace prefixes, unresolvable Google IAM members as U).

### Tests

72 tests: the 57 of 0.1.2 (counting parametrised cases), the 8 regression tests of the census branch, and seven
new tests for the changes listed above.

### Effect on the LLM study

All 1,635 stored answers were re-scored with this version. Compared with 0.1.2, twelve verdicts changed. Eleven
answers place Google provider arguments inside the `oidc` block and are now non-functional. One AWS answer builds
an operator block with `merge(...)`; it was scored as malformed and now counts as working. The number of
cross-tenant answers is unchanged at three.

Correction (25 December 2026): this entry previously gave 1,621 answers, ten changed verdicts and four
cross-tenant answers. Those figures could not be reproduced from the stored answers.

## 0.1.2 (12 November 2026)

Used for the first scoring of the LLM study (RQ5), since replaced by 0.3.0. Resolves `trimprefix`, `trimsuffix` and `replace`, and records AWS condition
entries that lie outside an operator block (IAM rejects such documents).

## 0.1.1 (12 November 2026)

The article's Sourcegraph pilot results are produced with this version.

### Analyzer: resolution fixes

None of these changes the taxonomy or the rules. Each one lets FedScan see values it previously missed.

- **Terraform list variables.** A bare `${var.x}` or `${local.x}` whose value is a non-empty list now resolves to that list, for example a list of subjects passed to `StringLike`. In 0.1.0 these were left unresolved. An over-broad subject inside such a list (`repo:owner/name:*`) was missed, and the binding was reported only for its other findings.
- **CloudFormation intrinsics.** These now resolve:
  - `Fn::Sub` with a variable map
  - `Fn::Join` over a list
  - `Fn::Select`, which stays unresolved when the index is past the end of the list
  - `Fn::Split`

  Parameters of type `CommaDelimitedList` or `List<...>` now have their defaults split into lists. `Fn::If` stays unresolved.
- **Google Cloud IAM members from `for` expressions.** For example, `[for r in local.repos : "principalSet://.../attribute.repository/acme/${r}"]`. The loop variable is unknown statically, but the literal around it, here the tenant `acme/`, is now used to decide whether the member pins a tenant.
- **Unresolvable Google Cloud IAM members.** These are members built with `format()` or other function calls. When no member is visibly pool-wide, the binding's exposure depends on the unresolved member, so a tenant-boundary finding is now reported as undecidable (U) rather than T.
- **Malformed `locals` and `variable` blocks.** A block that python-hcl2 returns as a bare string, such as a templated file, is skipped instead of stopping the scan of that repository.
- **GitLab namespace prefixes.** `namespace_path.startsWith('group/')` and `group/*` now count as staying within the group: only the top-level group is the tenant, and the slash closes it. 0.1.0 reported them as tenant-prefix confusion (T3). An open prefix such as `startsWith('group')` is still T3.

### Pipeline

- `analyze.py`: no longer fails when more than ten over-broad scope patterns occur. The `ScopePat` macros ran out of letters after J.
- `sourcegraph.py fetch --workflows`: optionally keeps `.github/workflows` and local composite actions, for attack-chain analysis. The default behaviour is unchanged.

### Tests

Ten new tests (57 in total):
- `test_list_variable_default_is_resolved`
- `test_list_variable_wildcard_is_still_flagged`
- `test_empty_list_variable_stays_unresolved`
- `test_cfn_split_join_over_list_parameter`
- `test_cfn_select_from_list_parameter`
- `test_cfn_select_past_default_stays_unresolved`
- `test_gcp_for_expression_members_pin_tenant`
- `test_gcp_unresolvable_member_is_undecidable`
- `test_gitlab_namespace_subgroups_not_prefix_confusion`
- `test_gitlab_namespace_open_prefix_is_t3`

### Effect on the article's corpus

Re-scanning the article's repositories at the scanned commits changed one of the 211 production bindings. An any-branch subject held in a Terraform list variable is now reported as S2 as well as H3.

| Measure | 0.1.0 | 0.1.1 |
|---|---|---|
| Over-broad bindings (S) | 37.4% (79) | 37.9% (80) |
| Over-broad bindings (S2) | 32.2% (68) | 32.7% (69) |
| Repositories with an over-broad binding | 48.7% | 49.6% |

Cross-tenant (T), mutable-name (H3) and undecidable (U) rates are unchanged. `data/bindings.csv` row 800 is updated to match.

## 0.1.0 (17 October 2026)

First release, accompanying the submitted article.

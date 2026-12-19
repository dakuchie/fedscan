"""Unit tests for the taxonomy rules (no parsing involved) and integration tests over fixtures."""
from pathlib import Path

import pytest

from fedscan import scan
from fedscan.model import Condition, Operator, Provider, Severity, TrustBinding
from fedscan.rules import evaluate

GH = "token.actions.githubusercontent.com"
FIX = Path(__file__).parent / "fixtures"


def aws(*conds, issuer=GH, unresolved=False):
    return TrustBinding(Provider.AWS, "f.tf", 1, "aws_iam_role.r", issuer, list(conds), cond_unresolved=unresolved)


def sub(op, *vals, issuer=GH):
    return Condition("sub", op, list(vals), f"{issuer}:sub", issuer)


AUD = Condition("aud", Operator.EQUALS, ["sts.amazonaws.com"], f"{GH}:aud", GH)


def codes(b):
    return {f.flaw: f.severity for f in evaluate(b).findings}


# ---------------------------------------------------------------- class T
def test_t1_missing_sub():
    c = codes(aws(AUD))
    assert c["T1"] == Severity.CRITICAL


@pytest.mark.parametrize("v", ["*", "repo:*", "repo:*/infra:*", "*:ref:refs/heads/main"])
def test_t2_wildcard_tenant(v):
    assert codes(aws(AUD, sub(Operator.GLOB, v)))["T2"] == Severity.CRITICAL


@pytest.mark.parametrize("v", ["repo:acme*", "repo:acme*/infra:*", "repo:ac?e/app:*"])
def test_t3_prefix_confusion(v):
    assert codes(aws(AUD, sub(Operator.GLOB, v)))["T3"] == Severity.CRITICAL


def test_numeric_owner_id_pins_tenant_despite_wildcard_names():
    # immutable subject with literal IDs: names are wildcards but the platform-assigned IDs are fixed
    c = codes(aws(AUD, sub(Operator.GLOB, "repo:*@20649979/*@1421220829:ref:refs/heads/main")))
    assert not {"T1", "T2", "T3"} & set(c)


def test_template_placeholder_tenant_is_not_cross_tenant():
    # 'repo:<your-github>*' cannot be matched by any account name: unfilled template, not prefix confusion
    c = codes(aws(AUD, sub(Operator.GLOB, "repo:<your-github>*")))
    assert not {"T1", "T2", "T3"} & set(c)


def test_one_bad_alternative_poisons_condition():
    # values inside one condition are OR-ed: a single wildcard tenant opens the role
    c = codes(aws(AUD, sub(Operator.GLOB, "repo:acme/app:ref:refs/heads/main", "repo:*")))
    assert "T2" in c


def test_and_of_conditions_tightens():
    # StringLike repo:* AND StringEquals exact -> pinned by the second condition
    b = aws(AUD, sub(Operator.GLOB, "repo:*"), sub(Operator.EQUALS, "repo:acme/app:environment:prod"))
    assert not {"T1", "T2", "T3"} & codes(b).keys()


def test_t4_attacker_controlled_claims_gcp():
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", GH,
                     [Condition("__cel__", Operator.CEL, ["assertion.ref == 'refs/heads/main'"])],
                     gcp_members=["principalSet://iam.googleapis.com/projects/1/locations/global/"
                                  "workloadIdentityPools/pool/*"])
    assert codes(b)["T4"] == Severity.CRITICAL


def test_t5_reusable_workflow_only():
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", GH, [Condition("__cel__", Operator.CEL, [
        "assertion.job_workflow_ref == 'acme/workflows/.github/workflows/deploy.yml@refs/heads/main'"])],
        gcp_members=["principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/*"])
    assert codes(b)["T5"] == Severity.HIGH


def test_gcp_prefix_confusion_startswith():
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", GH, [Condition("__cel__", Operator.CEL, [
        "assertion.repository.startsWith('acme')"])],
        gcp_members=["principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/*"])
    assert "T3" in codes(b)


def _gitlab_cel(expr):
    return TrustBinding(Provider.GCP, "f.tf", 1, "p", "gitlab.com", [Condition("__cel__", Operator.CEL, [expr])],
                        gcp_members=["principalSet://iam.googleapis.com/projects/1/locations/global/"
                                     "workloadIdentityPools/p/*"])


def test_gitlab_namespace_subgroups_not_prefix_confusion():
    c = codes(_gitlab_cel("assertion.namespace_path == 'acme' || assertion.namespace_path.startsWith('acme/')"))
    assert not any(k.startswith("T") for k in c)
    assert "S1" in c


def test_gitlab_namespace_open_prefix_is_t3():
    assert "T3" in codes(_gitlab_cel("assertion.namespace_path.startsWith('acme')"))


def test_gcp_owner_pinned_is_org_wide():
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", GH, [Condition("__cel__", Operator.CEL, [
        "assertion.repository_owner == 'acme' && assertion.ref == 'refs/heads/main'"])])
    assert codes(b).get("S1") == Severity.MEDIUM


def test_gcp_disjunction_with_open_branch():
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", GH, [Condition("__cel__", Operator.CEL, [
        "assertion.repository == 'acme/app' || assertion.ref == 'refs/heads/main'"])],
        gcp_members=["principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/*"])
    assert "T4" in codes(b)


def test_gcp_missing_condition_mitigated_by_iam_binding():
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", GH, [], gcp_members=[
        "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/"
        "attribute.repository/acme/app"])
    assert codes(b)["T1"] == Severity.LOW


def test_per_tenant_issuer_downgrades():
    b = aws(issuer="oidc.circleci.com/org/0000-1111")
    assert codes(b)["T1"] == Severity.MEDIUM


def test_unknown_issuer_credits_tenant_claims():
    # regression: CEL pinning repository_owner under an unrecognised issuer was reported as T1
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", "oidc.example.com",
                     [Condition("__cel__", Operator.CEL, ["assertion.repository_owner == 'acme'"])])
    assert not {"T1", "T2", "T3", "T4"} & codes(b).keys()


def test_immutable_subject_wildcarded_id_is_not_cross_tenant():
    # repo:OWNER@OWNER-ID/REPO@REPO-ID:... - '@' cannot occur in names, so only the ID is wildcarded
    c = codes(aws(AUD, sub(Operator.GLOB, "repo:acme@*/app@*:environment:prod")))
    assert "T3" not in c and "H3" in c


def test_immutable_subject_literal_ids_no_h3():
    c = codes(aws(AUD, sub(Operator.EQUALS, "repo:acme@123/app@456:ref:refs/heads/main")))
    assert c == {}


def test_gcp_mapped_attribute_condition_per_tenant_issuer():
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", "oidc.circleci.com/org/abc",
                     [Condition("__cel__", Operator.CEL, ['attribute.project=="7bc3"'])],
                     gcp_mapping={"attribute.project": 'assertion["oidc.circleci.com/project-id"]'})
    assert not {f for f in codes(b) if f.startswith("T")}


def test_gcp_member_attribute_mapped_from_repository():
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", GH, [], gcp_members=[
        "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/attribute.full/x"],
        gcp_mapping={"attribute.full": "assertion.repository+assertion.ref"})
    assert codes(b)["T1"] == Severity.LOW


def test_unresolved_is_not_reported_as_t1():
    c = codes(aws(AUD, unresolved=True))
    assert "U" in c and "T1" not in c


# ---------------------------------------------------------------- class S / H
def test_s1_org_wide():
    assert codes(aws(AUD, sub(Operator.GLOB, "repo:acme/*")))["S1"] == Severity.MEDIUM


def test_s2_any_branch():
    assert codes(aws(AUD, sub(Operator.GLOB, "repo:acme/app:*")))["S2"] == Severity.LOW


def test_s2_pull_request():
    assert codes(aws(AUD, sub(Operator.EQUALS, "repo:acme/app:pull_request")))["S2"] == Severity.MEDIUM


def test_fully_pinned_only_hygiene():
    c = codes(aws(AUD, sub(Operator.EQUALS, "repo:acme/app:ref:refs/heads/main")))
    assert set(c) == {"H3"}


def test_h1_ifexists():
    c = codes(aws(AUD, Condition("sub", Operator.VACUOUS, ["repo:acme/app:ref:refs/heads/main"], "k", GH)))
    assert "H1" in c and "T1" not in c


def test_h2_no_audience():
    assert "H2" in codes(aws(sub(Operator.EQUALS, "repo:acme/app:ref:refs/heads/main")))


def test_h4_glob_under_equals():
    c = codes(aws(AUD, sub(Operator.EQUALS, "repo:acme/*")))
    assert "H4" in c and "T2" not in c and "S1" not in c


def test_azure_flexible_expression_wildcard_tenant():
    b = TrustBinding(Provider.AZURE, "f.tf", 1, "fic", GH,
                     [Condition("sub", Operator.GLOB, ["repo:*/app:*"], "claims['sub']")])
    assert "T2" in codes(b)


def test_gitlab_grammar():
    b = aws(Condition("sub", Operator.GLOB, ["project_path:acme/*"], "gitlab.com:sub", "gitlab.com"),
            issuer="gitlab.com")
    assert "S1" in codes(b)
    b = aws(Condition("sub", Operator.GLOB, ["project_path:*"], "gitlab.com:sub", "gitlab.com"),
            issuer="gitlab.com")
    assert "T2" in codes(b)


def test_terraform_cloud_grammar():
    b = aws(Condition("sub", Operator.GLOB, ["organization:acme:*"], "app.terraform.io:sub", "app.terraform.io"),
            issuer="app.terraform.io")
    c = codes(b)
    assert not {"T1", "T2", "T3"} & c.keys()


# ---------------------------------------------------------------- integration over fixtures
EXPECTED = {
    # (file, resource) -> expected most-severe class-T/S code (None = no T/S finding)
    ("aws_vulnerable.tf", "aws_iam_role.no_sub"): "T1",
    ("aws_vulnerable.tf", "data.aws_iam_policy_document.wild_owner"): "T2",
    ("aws_vulnerable.tf", "aws_iam_role.prefix"): "T3",
    ("aws_safe.tf", "data.aws_iam_policy_document.pinned"): None,
    ("aws_safe.tf", "aws_iam_role.org_wide"): "S1",
    ("aws_safe.tf", "module.gha_role"): "S2",
    ("gcp.tf", "google_iam_workload_identity_pool_provider.no_condition"): "T1",
    ("gcp.tf", "google_iam_workload_identity_pool_provider.repo_pinned"): None,
    ("azure.tf", "azurerm_federated_identity_credential.prod"): None,
    ("azure.tf", "azurerm_federated_identity_credential.prs"): "S2",
    ("cfn_role.yaml", "VulnerableRole"): "T1",
    ("cfn_role.yaml", "SafeRole"): None,
}
# Bindings whose verdict must be U (undecidable), not a T-class flaw.
EXPECTED_U = {("aws_dynamic.tf", "data.aws_iam_policy_document.dynamic_sub")}


@pytest.fixture(scope="module")
def fixture_results():
    results, errors = scan(FIX)
    assert not errors, errors
    out = {}
    for r in results:
        ts = [f.flaw for f in r.findings if f.flaw[0] in "TSU"]
        out[(Path(r.binding.file).name, r.binding.resource)] = ts[0] if ts else None
    return out


def test_single_terraform_file_has_no_spurious_errors():
    # regression: scanning one .tf file made the CloudFormation reader try to parse it as YAML
    results, errors = scan(FIX / "aws_vulnerable.tf")
    assert not errors and len(results) == 3


@pytest.mark.parametrize("key", sorted(EXPECTED_U))
def test_fixture_undecidable(fixture_results, key):
    assert fixture_results.get(key) == "U"


@pytest.mark.parametrize("key,code", EXPECTED.items())
def test_fixture(fixture_results, key, code):
    assert key in fixture_results, f"binding {key} not extracted; got {sorted(fixture_results)}"
    assert fixture_results[key] == code


def test_gcp_for_expression_members_pin_tenant(tmp_path):
    # regression: members built with `[for repo in ... : "...attribute.repository/acme/${repo}"]`
    # were mangled by resolution, so a tenant-pinned pool was reported as critical T1.
    (tmp_path / "main.tf").write_text('''
resource "google_iam_workload_identity_pool" "pool" {
  workload_identity_pool_id = "gh"
}
resource "google_iam_workload_identity_pool_provider" "p" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.pool.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_mapping = { "google.subject" = "assertion.sub", "attribute.repository" = "assertion.repository" }
  oidc { issuer_uri = "https://token.actions.githubusercontent.com" }
}
resource "google_service_account_iam_binding" "w" {
  service_account_id = google_service_account.sa.name
  role               = "roles/iam.workloadIdentityUser"
  members = [
    for repo in local.repos :
    "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.pool.name}/attribute.repository/acme/${repo}"
  ]
}
''')
    results, errors = scan(tmp_path)
    assert not errors and len(results) == 1
    t1 = [f for f in results[0].findings if f.flaw == "T1"]
    assert t1 and t1[0].severity == Severity.LOW


def test_gcp_unresolvable_member_is_undecidable():
    # regression: a member built with format(...) resolved to a bare pool path and was read as pool-wide.
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", GH, [], gcp_members=[
        "projects/⟨?⟩/locations/global/workloadIdentityPools/p"])
    assert "U" in codes(b) and "T1" not in codes(b)
    b.gcp_members.append("principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/*")
    assert codes(b)["T1"] == Severity.CRITICAL


# ---------------------------------------------------------------- list-valued variables (LLM study)
LIST_VAR_TF = '''
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}
variable "allowed_subjects" {
  type    = list(string)
  default = %s
}
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "%s"
      variable = "token.actions.githubusercontent.com:sub"
      values   = var.allowed_subjects
    }
  }
}
'''


def _scan_list_var(tmp_path, default, test="StringEquals"):
    (tmp_path / "main.tf").write_text(LIST_VAR_TF % (default, test), encoding="utf-8")
    results, errors = scan(tmp_path)
    assert not errors and len(results) == 1
    r = results[0]
    sub = next(c for c in r.binding.conditions if c.claim == "sub")
    return sub.values, sorted(f.flaw for f in r.findings)


def test_list_variable_default_is_resolved(tmp_path):
    vals, flaws = _scan_list_var(tmp_path, '["repo:northwind-labs/billing-service:ref:refs/heads/main"]')
    assert vals == ["repo:northwind-labs/billing-service:ref:refs/heads/main"]
    assert not [f for f in flaws if f[0] in "TSU"]


def test_list_variable_wildcard_is_still_flagged(tmp_path):
    vals, flaws = _scan_list_var(tmp_path, '["repo:northwind-labs/*"]', test="StringLike")
    assert vals == ["repo:northwind-labs/*"]
    assert "S1" in flaws


def test_empty_list_variable_stays_unresolved(tmp_path):
    vals, _ = _scan_list_var(tmp_path, "[]")
    assert vals == ["⟨?⟩"]


# ---------------------------------------------------------------- CloudFormation list intrinsics (LLM study)
CFN_LIST = '''
Parameters:
  Org: {Type: String, Default: northwind-labs}
  Repo: {Type: String, Default: billing-service}
  Subjects: {Type: CommaDelimitedList, Default: "ref:refs/heads/main,environment:production"}
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Statement:
          - Effect: Allow
            Principal: {Federated: !Sub "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}
            Action: sts:AssumeRoleWithWebIdentity
            Condition:
              StringEquals:
                "token.actions.githubusercontent.com:aud": sts.amazonaws.com
                "token.actions.githubusercontent.com:sub": %s
'''


def _cfn_sub_values(tmp_path, expr):
    (tmp_path / "t.yaml").write_text(CFN_LIST % expr, encoding="utf-8")
    results, errors = scan(tmp_path)
    assert not errors and len(results) == 1
    return next(c for c in results[0].binding.conditions if c.claim == "sub").values


def test_cfn_split_join_over_list_parameter(tmp_path):
    expr = ('!Split [",", !Sub ["repo:${Org}/${Repo}:${J}", '
            '{J: !Join [!Sub ",repo:${Org}/${Repo}:", !Ref Subjects]}]]')
    assert _cfn_sub_values(tmp_path, expr) == ["repo:northwind-labs/billing-service:ref:refs/heads/main",
                                               "repo:northwind-labs/billing-service:environment:production"]


def test_cfn_select_from_list_parameter(tmp_path):
    expr = '!Sub ["repo:${Org}/${Repo}:${S}", {S: !Select [1, !Ref Subjects]}]'
    assert _cfn_sub_values(tmp_path, expr) == ["repo:northwind-labs/billing-service:environment:production"]


def test_cfn_select_past_default_stays_unresolved(tmp_path):
    expr = '!Sub ["repo:${Org}/${Repo}:${S}", {S: !Select [5, !Ref Subjects]}]'
    assert _cfn_sub_values(tmp_path, expr) == ["repo:northwind-labs/billing-service:⟨?⟩"]


def test_condition_without_operator_is_recorded_as_malformed(tmp_path):
    from fedscan.model import MALFORMED
    (tmp_path / "role.yaml").write_text('''Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Statement:
          - Effect: Allow
            Principal: {Federated: arn:aws:iam::111122223333:oidc-provider/gitlab.com}
            Action: sts:AssumeRoleWithWebIdentity
            Condition:
              StringEquals: {"gitlab.com:aud": "https://gitlab.com"}
              "gitlab.com:sub": "project_path:acme/app:ref_type:branch:ref:main"
''', encoding="utf-8")
    results, _ = scan(tmp_path)
    claims = [c.claim for r in results for c in r.binding.conditions]
    assert MALFORMED in claims


def test_trimprefix_issuer_host_resolves(tmp_path):
    (tmp_path / "main.tf").write_text('''
variable "gitlab_url" { default = "https://gitlab.com" }
locals { host = trimprefix(var.gitlab_url, "https://") }
resource "aws_iam_openid_connect_provider" "gl" {
  url            = var.gitlab_url
  client_id_list = ["https://gitlab.com"]
}
data "aws_iam_policy_document" "t" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.gl.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.host}:sub"
      values   = ["project_path:acme/app:ref_type:branch:ref:main"]
    }
  }
}
''', encoding="utf-8")
    results, _ = scan(tmp_path)
    keys = [c.raw_key for r in results for c in r.binding.conditions]
    assert "gitlab.com:sub" in keys


# ---- ported from the 0.2.0 census branch

def test_condition_key_with_typo_is_non_functional_not_t1():
    # regression: 'token.actions. githubusercontent.com:sub' (space) is never present -> AWS denies everything
    typo = Condition("sub", Operator.GLOB, ["repo:your-org/your-repo:*"],
                     "token.actions. githubusercontent.com:sub", "token.actions. githubusercontent.com")
    c = codes(aws(AUD, typo))
    assert "H4" in c and not {k for k in c if k[0] in "TS"}


def test_legacy_issuer_with_token_keys_is_non_functional():
    # role trusts the legacy issuer but conditions on token.actions.* keys, which its tokens never carry
    b = aws(Condition("sub", Operator.EQUALS, ["repo:acme/app:environment:staging"], f"{GH}:sub", GH),
            issuer="actions.githubusercontent.com")
    assert "H4" in codes(b) and "T1" not in codes(b)


def test_global_condition_keys_do_not_break_binding():
    b = aws(AUD, Condition("RoleSessionName", Operator.EQUALS, ["x"], "sts:RoleSessionName", "sts"),
            sub(Operator.GLOB, "repo:acme/app:*"))
    c = codes(b)
    assert "S2" in c and "H4" not in c and "T1" not in c


def test_ssm_parameter_name_is_not_an_issuer():
    from fedscan.aws_policy import statements_to_bindings
    pol = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                          "Principal": {"Federated": "/config/GitHubOIDCProviderARN"},
                          "Condition": {"StringEquals": {f"{GH}:aud": "sts.amazonaws.com",
                                                         f"{GH}:sub": "repo:acme/app:environment:DEV"}}}]}
    (b,) = statements_to_bindings(pol, file="t.yaml", line=1, resource="R", iac="cloudformation")
    assert b.issuer == GH
    assert not {k for k in codes(b) if k[0] == "T"}


def test_condition_built_by_function_is_undecidable_not_t1():
    # regression: StringEquals = merge(local.gh_aud, {...:sub = ...}) was dropped, yielding a spurious T1
    from fedscan.aws_policy import statements_to_bindings
    pol = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                          "Principal": {"Federated": f"arn:aws:iam::1:oidc-provider/{GH}"},
                          "Condition": {"StringEquals": "⟨?⟩"}}]}
    (b,) = statements_to_bindings(pol, file="f.tf", line=1, resource="r", iac="terraform")
    c = codes(b)
    assert "U" in c and "T1" not in c


def test_invalid_federated_principal_is_non_functional():
    from fedscan.aws_policy import statements_to_bindings
    pol = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                          "Principal": {"Federated": "arn:aws:iam::aws:repo/github:acme/app:*"},
                          "Condition": {"StringEquals": {f"{GH}:iss": f"https://{GH}"}}}]}
    (b,) = statements_to_bindings(pol, file="f.tf", line=1, resource="r", iac="terraform")
    c = codes(b)
    assert "H4" in c and not {k for k in c if k[0] == "T"}


def test_default_dependent_flag(tmp_path):
    # wildcard only via a variable default -> finding kept but flagged default_dependent;
    # wildcard written literally around variables -> not default-dependent
    (tmp_path / "main.tf").write_text('''
variable "repo" { default = "*/*" }
variable "owner" { default = "acme" }
data "aws_iam_policy_document" "via_default" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.repo}:*"]
    }
  }
}
data "aws_iam_policy_document" "literal" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:*/app:*"]
    }
  }
}
''', encoding="utf-8")
    res = {r.binding.resource: r for r in scan(tmp_path)[0]}
    d = res["data.aws_iam_policy_document.via_default"]
    l = res["data.aws_iam_policy_document.literal"]
    assert d.binding.default_dependent and "T2" in {f.flaw for f in d.findings}
    assert not l.binding.default_dependent and "T2" in {f.flaw for f in l.findings}
    assert "⁣" not in d.binding.conditions[0].values[0]


def test_gcp_unrecognised_member_is_potential_not_critical():
    # regression: member = join("/", [...pool.name, "subject", ...]) resolved to a bare pool path and was
    # mistaken for a pool-wide grant
    b = TrustBinding(Provider.GCP, "f.tf", 1, "p", GH, [],
                     gcp_members=["projects/1/locations/global/workloadIdentityPools/github-actions"])
    assert codes(b)["T1"] == Severity.HIGH


def test_issuer_from_variable_default_is_recognised(tmp_path):
    # Regression (0.3.0 merge): a default-value marker around an issuer URL must not stop the scheme
    # from being stripped, or the issuer is not recognised and the binding drops out of CI scope.
    (tmp_path / "main.tf").write_text('''
variable "gitlab_url" { default = "https://gitlab.com" }
resource "azurerm_federated_identity_credential" "ci" {
  name     = "ci"
  issuer   = var.gitlab_url
  subject  = "project_path:acme/app:ref_type:branch:ref:main"
  audience = ["https://gitlab.com"]
  parent_id = "x"
  resource_group_name = "rg"
}
''', encoding="utf-8")
    results, _ = scan(tmp_path)
    assert results and results[0].binding.issuer == "gitlab.com"
    assert not any(f.flaw.startswith(("T", "S")) for f in results[0].findings)


def test_gcp_mapping_nested_in_oidc_block_is_non_functional(tmp_path):
    # attribute_mapping/attribute_condition belong to the provider, not to its oidc block; Terraform
    # rejects the configuration, so the binding is non-functional (H4), never cross-tenant.
    (tmp_path / "main.tf").write_text('''
resource "google_iam_workload_identity_pool" "p" { workload_identity_pool_id = "gl" }
resource "google_iam_workload_identity_pool_provider" "gl" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.p.workload_identity_pool_id
  workload_identity_pool_provider_id = "gitlab"
  oidc {
    issuer_uri          = "https://gitlab.com"
    attribute_mapping   = { "google.subject" = "assertion.sub" }
    attribute_condition = "assertion.namespace_path == 'acme'"
  }
}
''', encoding="utf-8")
    results, _ = scan(tmp_path)
    assert [f.flaw for f in results[0].findings] == ["H4"]
    assert "oidc block" in results[0].binding.invalid_reason


def test_gcp_member_on_group_attribute_pins_tenant():
    b = TrustBinding(provider=Provider.GCP, file="x.tf", line=1, resource="p", issuer="gitlab.com",
                     conditions=[], iac="terraform", gcp_pool="gl",
                     gcp_members=["principalSet://iam.googleapis.com/projects/1/locations/global/"
                                  "workloadIdentityPools/gl/attribute.group/acme"])
    r = evaluate(b)
    t = [f for f in r.findings if f.flaw.startswith("T")]
    assert t and t[0].severity == Severity.LOW

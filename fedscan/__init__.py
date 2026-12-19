"""fedscan - static analysis of OIDC workload-identity-federation trust conditions in IaC."""
from __future__ import annotations

__version__ = "0.3.0"

from .model import DEFAULT_MARK, Result, TrustBinding  # noqa: E402


def _strip(s):
    return s.replace(DEFAULT_MARK, "") if isinstance(s, str) else s


def _finalise(b: TrustBinding) -> TrustBinding:
    """Remove default-value markers; flag the binding if any claim condition depended on a default."""
    b.default_dependent = any(DEFAULT_MARK in v for c in b.conditions for v in c.values) or \
        any(DEFAULT_MARK in m for m in b.gcp_members)
    for c in b.conditions:
        c.values = [_strip(v) for v in c.values]
        c.raw_key, c.key_issuer = _strip(c.raw_key), _strip(c.key_issuer)
    b.issuer = _strip(b.issuer)
    b.gcp_members = [_strip(m) for m in b.gcp_members]
    b.gcp_mapping = {_strip(k): _strip(v) for k, v in b.gcp_mapping.items()}
    b.gcp_pool = _strip(b.gcp_pool)
    return b


def scan(path) -> tuple[list[Result], list[tuple[str, str]]]:
    """Extract every trust binding under `path` (Terraform + CloudFormation) and evaluate it."""
    from . import cloudformation, terraform
    from .rules import evaluate

    bindings, errors = terraform.extract(path)
    cfn, cfn_errors = cloudformation.extract(path)
    return [evaluate(_finalise(b)) for b in bindings + cfn], errors + cfn_errors

# Contributing to FedScan

Thanks for helping. The most useful contributions are:

- **False positives and false negatives.** Open an issue with a minimal infrastructure file that shows the problem, the finding you got and the one you expected. Remove real account IDs, tenant names and repository names first.
- **New IaC patterns.** Modules, providers or resource types that FedScan does not yet read.
- **New issuers.** CI/CD platforms whose OIDC tokens are not recognised.

## Development

```bash
pip install -e ".[dev]"
pytest
```

Every change to the rules or the resolver needs a test in `tests/test_rules.py`, and every fixture must be synthetic. Never add infrastructure code copied from a real repository.

Pull requests run the test suite on Python 3.10 to 3.14 and a CLI smoke test. Describe user-visible changes in `CHANGELOG.md`.

## License

By contributing you agree that your contribution is licensed under Apache-2.0, the license of this project.

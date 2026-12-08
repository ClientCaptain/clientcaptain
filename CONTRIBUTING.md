# Contributing to ClientCaptain

Thank you for helping improve ClientCaptain's CLI, Python SDK, documentation,
and tests. We welcome contributions from the community.

## Claim an issue

Before starting work, comment on an open, unassigned issue to let others know
you are working on it. If you want to propose a new feature or a large change, open an issue first to discuss it with the maintainers. This helps avoid duplicate work and ensures your contribution aligns with the project's goals.

## Set up locally

Use Python 3.12 or newer. `click>=8.2.0` is required for `CliRunner`'s separate
stdout and stderr capture.

```bash
git clone https://github.com/ClientCaptain/clientcaptain.git
cd clientcaptain
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e . "click>=8.2.0"
```

On Windows, activate the environment with:

```powershell
.venv\Scripts\activate.ps1
```

## Run tests

From the repository root, run the suite against the local source files:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

On Windows (PowerShell):

```powershell
$env:PYTHONPATH="src"; python -m unittest discover -s tests -v
```

Tests use mocked HTTP and DNS responses; no live API or DNS access is needed.

## Pull requests

- Keep changes focused and include unit tests for bug fixes or new behaviour.
- Avoid updating README.md or other documentation unless the change is relevant to the PR.
- Run the test suite above and include the result in your PR description.
- Reference the issue in the PR description, for example: `Closes #123`.

## AI-assisted contributions

AI tools may assist with contributions, but you are responsible for reviewing
and testing all submitted changes. Do not submit generated content you cannot
explain, or include secrets or sensitive data in prompts, code, or tests.

## Security vulnerabilities

As per [SECURITY.md](https://github.com/ClientCaptain/clientcaptain/blob/main/SECURITY.md), do not report security vulnerabilities in public issues or PRs. Email
[hello@clientcaptain.io](mailto:hello@clientcaptain.io) privately.

Please also review our [Code of Conduct](https://github.com/ClientCaptain/clientcaptain/blob/main/CODE_OF_CONDUCT.md).

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](https://github.com/ClientCaptain/clientcaptain/blob/main/LICENSE).
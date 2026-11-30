# Contributing to ClientCaptain

Thank you for helping improve ClientCaptain. Contributions to the CLI, Python SDK,
documentation, tests, and issue reports are welcome.

## Ways to contribute

- Report bugs or unexpected behavior.
- Suggest or implement CLI and SDK improvements.
- Improve examples and documentation.
- Add or update tests.
- Review open issues and pull requests.

For security vulnerabilities, do not use a public issue or pull request. Follow
the [security policy](./SECURITY.md).

## Development setup

ClientCaptain requires Python 3.10 or newer.

1. Fork the repository and clone your fork:

   ```bash
   git clone https://github.com/<your-user>/client-captain-cli.git
   cd client-captain-cli
   ```

2. Create and activate a virtual environment:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

   On Windows, activate it with:

   ```powershell
   .venv\Scripts\activate
   ```

3. Install the project in editable mode:

   ```bash
   python -m pip install --upgrade pip
   python -m pip install -e .
   ```

The editable install provides the `clientcaptain` command through the
`clientcaptain.cli:app` entry point.

## Running tests

Run the complete test suite from the repository root:

```bash
python -m unittest discover -s tests -v
```

You can also run one test module while developing:

```bash
python -m unittest tests/test_cli.py -v
python -m unittest tests/test_sdk.py -v
```

All tests use mocked HTTP and DNS responses; no live API or DNS request is
required. Add a focused test for every behavior change or regression fix.

## Testing the CLI manually

To exercise the CLI against the public API:

```bash
clientcaptain check suspicious@tempmail.com
clientcaptain check example.com --json
clientcaptain check 185.220.101.5
```

To test against a local or staging service:

```bash
clientcaptain check example.com --api-url http://localhost:8000
# or
CLIENTCAPTAIN_API_URL=http://localhost:8000 clientcaptain check example.com
```

Do not place real API keys or credentials in issues, test fixtures, or commits.
The SDK supports an API key for Bearer authentication, but tests and examples
must use clearly non-sensitive placeholders.

## Making changes

- Keep changes focused and preserve existing behavior unless a change is
  intentional and documented.
- Follow the existing Python style and project conventions.
- Add or update unit tests alongside implementation changes.
- Update `README.md` for user-visible CLI or SDK changes.
- Do not commit generated files, virtual environments, credentials, or local
  configuration.

Before submitting a pull request, run:

```bash
python -m unittest discover -s tests -v
python -m pip check
```

## Pull requests

1. Create a feature branch from the default branch.
2. Keep each pull request scoped to one logical change.
3. Add a clear description of the problem and the proposed solution.
4. Include testing details and the commands you ran.
5. Link related issues when applicable.
6. Ensure the test suite passes before requesting a review.

Pull requests should include tests for bug fixes and new behavior. Screenshots
or terminal output are helpful for visible CLI presentation changes.

## Reporting bugs

Please include:

- A clear description of the expected and actual behavior
- Steps to reproduce the issue
- The command or SDK code used
- Your Python and operating-system versions
- Relevant output, after removing API keys and other sensitive data

## License

By contributing, you agree that your contributions will be licensed under the
[MIT License](./LICENSE).
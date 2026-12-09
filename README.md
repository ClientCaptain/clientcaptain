# ClientCaptain

**Project:** [Website](https://clientcaptain.io) · [Documentation](https://clientcaptain.io/docs) · [GitHub](https://github.com/ClientCaptain/clientcaptain) · [Email](mailto:hello@clientcaptain.io)

**Social:**
[![LinkedIn](https://img.shields.io/badge/LinkedIn-ClientCaptain-blue?style=social&logo=linkedin)](https://www.linkedin.com/company/clientcaptain)
[![X](https://img.shields.io/badge/X-ClientCaptain-black?style=social&logo=x)](https://www.x.com/clientcaptain)
[![YouTube](https://img.shields.io/badge/YouTube-ClientCaptain-red?style=social&logo=youtube)](https://www.youtube.com/@clientcaptain)
[![Instagram](https://img.shields.io/badge/Instagram-clientcaptain.io-E4405F?style=social&logo=instagram)](https://www.instagram.com/clientcaptain.io)
[![Facebook](https://img.shields.io/badge/Facebook-ClientCaptain-blue?style=social&logo=facebook)](https://www.facebook.com/clientcaptain)

Open-source CLI and Python SDK for email, domain, and IP screening.

## What's new in v1.1.0

- Export screening results as CSV with `--csv`.
- Batch CSV and JSON output for `--file` requests.
- Validate email, domain, and IP inputs before making API requests.
- Use typed SDK exceptions for authentication, rate-limit, timeout, API, and network failures.
- Print the installed package version with `clientcaptain --version` or `clientcaptain -V`.
- Identify CLI and Python SDK requests with dynamic User-Agent headers.

## Install

```bash
pip install clientcaptain
```

## CLI

```bash
clientcaptain check suspicious@tempmail.com
clientcaptain check example.com
clientcaptain check 185.220.101.5
```

Pass `--json` (`-j`) to print the raw JSON API response for shell scripts or CI/CD pipelines:

```bash
clientcaptain check suspicious@tempmail.com --json
```

`clientcaptain check --file targets.txt --json` reads one target per line and prints one JSON array
of successful responses in file order. If any check fails, the command exits with status `1`.

Use `--csv` to print a structured CSV table instead:

```bash
clientcaptain check suspicious@tempmail.com --csv
clientcaptain check --file targets.txt --csv
```

`--json` and `--csv` are mutually exclusive. Batch files accept one target per line; blank lines and lines beginning with `#` are ignored.

Show the installed package version:

```bash
clientcaptain --version
clientcaptain -V
```

Email, domain, and IP targets are validated before a screening request is sent. Invalid targets
exit with status `2`.

To override the default API endpoint (for example, when testing locally), pass `--api-url` or set `CLIENTCAPTAIN_API_URL`:

```bash
clientcaptain check 185.220.101.5 --api-url http://localhost:8000
CLIENTCAPTAIN_API_URL=http://localhost:8000 clientcaptain check 185.220.101.5
```

## Python SDK

```python
from clientcaptain import ClientCaptain

client = ClientCaptain()
result = client.screen(email="user@example.com")
print(result["verdict"])  # ALLOW | FLAG | BLOCK
```

`api_key` is optional. Anonymous requests work within public rate limits (`10 requests/min`, `200 requests/day` per IP). Pass `api_key` for authenticated endpoints, or override `base_url` and `timeout`:

```python
client = ClientCaptain(
    base_url="https://www.api.clientcaptain.io",
    api_key="cc_live_...",
    timeout=10.0,
)
result = client.screen(ip="185.220.101.5")
```

The SDK validates its input before sending an HTTP request and uses normalized payload values.

Handle API failures with the exported typed exceptions:

```python
from clientcaptain import (
    ClientCaptain,
    ClientCaptainAuthError,
    ClientCaptainRateLimitError,
    ClientCaptainTimeoutError,
    ClientCaptainAPIError,
)

try:
    result = ClientCaptain().screen(ip="185.220.101.5")
except ClientCaptainAuthError as exc:
    print(exc.status_code, exc.detail)
except ClientCaptainRateLimitError as exc:
    print(exc.status_code, exc.retry_after)
except ClientCaptainTimeoutError:
    print("The request timed out")
except ClientCaptainAPIError as exc:
    print(exc.status_code, exc.detail)
```

All SDK-specific exceptions inherit from `ClientCaptainError`. The SDK also accepts a custom
`headers` mapping; a caller-provided `User-Agent` is preserved. By default it sends
`clientcaptain-python/<installed-version>`.

Async usage:

```python
import asyncio
from clientcaptain import ClientCaptain

async def main() -> None:
    client = ClientCaptain()
    result = await client.screen_async(ip="185.220.101.5")
    print(result)

asyncio.run(main())
```

## Data & Privacy

- **Local DNS checks:** `MX`, `SPF`, and `DMARC` lookups run directly from your machine against your configured DNS resolver.
- **API lookups:** Only the normalized target (`email`, `domain`, or `ip`) is sent over HTTPS to `www.api.clientcaptain.io` to check disposable domain lists and IP/CIDR blocklists. Nothing else is sent or logged. The API does not store any personally identifiable information (PII) or other sensitive data.
- **Failure behaviour:** If the API is unreachable, rate-limited (`HTTP 429`), or returns an invalid payload, the CLI exits with status code `1` and the SDK raises an exception rather than defaulting to `ALLOW`.

## Disclaimer

ClientCaptain verdicts, DNS results, and threat-intelligence data are provided
on a best-effort basis. They may be incomplete, delayed, unavailable, or
incorrect, and must not be relied upon as the sole basis for security,
compliance, identity, or access-control decisions. No result or absence of a
signal guarantees that a target is safe or malicious.

Use ClientCaptain with appropriate human review and other independent security
controls. The software is provided under the MIT License without guarantees
or warranties as described in the license.

## Contributing

See [CONTRIBUTING.md](https://github.com/ClientCaptain/clientcaptain/blob/main/CONTRIBUTING.md) for development setup, testing, and pull request guidance.
For security vulnerabilities, follow [SECURITY.md](https://github.com/ClientCaptain/clientcaptain/blob/main/SECURITY.md) instead of opening a public issue.
Please also review our [Code of Conduct](https://github.com/ClientCaptain/clientcaptain/blob/main/CODE_OF_CONDUCT.md).

## License

MIT License. See [LICENSE](https://github.com/ClientCaptain/clientcaptain/blob/main/LICENSE).

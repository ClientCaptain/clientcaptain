import csv
import importlib.metadata
import io
import ipaddress
import json
from typing import Literal

import dns.exception
import dns.resolver
import httpx
import typer
from rich.console import Console
from rich.table import Table

from pathlib import Path

from clientcaptain.validation import validate_target

from .exceptions import (
    ClientCaptainAuthError,
    ClientCaptainError,
    ClientCaptainRateLimitError,
    ClientCaptainTimeoutError,
)
from .sdk import (
    DEFAULT_BACKOFF_FACTOR,
    DEFAULT_MAX_RETRIES,
    post_with_retry,
    raise_for_api_error,
)

app = typer.Typer(add_completion=False, no_args_is_help=True)
console = Console()
err_console = Console(stderr=True)
DEFAULT_API_URL = "https://www.api.clientcaptain.io"
VALID_VERDICTS = {"ALLOW", "FLAG", "BLOCK"}


def _get_version() -> str:
    try:
        return importlib.metadata.version("clientcaptain")
    except importlib.metadata.PackageNotFoundError:
        return "dev"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"clientcaptain {_get_version()}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool | None = typer.Option(
        None,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the installed ClientCaptain version and exit.",
    ),
) -> None:
    """ClientCaptain deterministic screening CLI."""

def resolve(domain: str, record: str) -> tuple[Literal["ok", "absent", "error"], list[str]]:
    try:
        answers = dns.resolver.resolve(domain, record, lifetime=2.0)
        return "ok", [answer.to_text().strip('"') for answer in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return "absent", []
    except (dns.exception.Timeout, dns.resolver.NoNameservers, Exception):
        return "error", []


def target_type(target: str) -> Literal["email", "domain", "ip"]:
    try:
        ipaddress.ip_address(target)
        return "ip"
    except ValueError:
        pass
    if "@" in target and not target.startswith("@") and not target.endswith("@"):
        return "email"
    return "domain"


def add_dns_rows(table: Table, domain: str) -> tuple[str, str, str]:
    mx_state, mx_records = resolve(domain, "MX")
    txt_state, txt_records = resolve(domain, "TXT")
    dmarc_state, dmarc_records = resolve(f"_dmarc.{domain}", "TXT")

    mx_status = "UNAVAILABLE" if mx_state == "error" else ("PASS" if mx_records else "FAIL")
    spf_ok = any(v.upper().startswith("V=SPF1") for v in txt_records)
    spf_status = "UNAVAILABLE" if txt_state == "error" else ("PASS" if spf_ok else "FAIL")
    dmarc_ok = any(v.upper().startswith("V=DMARC1") for v in dmarc_records)
    dmarc_status = "UNAVAILABLE" if dmarc_state == "error" else ("PASS" if dmarc_ok else "FAIL")

    table.add_row("MX", mx_status, domain)
    table.add_row("SPF", spf_status, domain)
    table.add_row("DMARC", dmarc_status, f"_dmarc.{domain}")
    return mx_status, spf_status, dmarc_status


CSV_COLUMNS = ("target", "type", "mx", "spf", "dmarc", "verdict", "signals")


def _run_single_check(
    target: str,
    json_output: bool,
    api_url: str,
    csv_output: bool = False,
    *,
    batch: bool = False,
    max_retries: int = DEFAULT_MAX_RETRIES,
    backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
) -> tuple[dict | None, dict[str, str] | None]:
    """Screen a target using local DNS checks and ClientCaptain threat intelligence."""
    normalized = target.strip()
    if not normalized:
        err_console.print("[red]Target cannot be empty.[/red]")
        if batch:
            return None, None
        raise typer.Exit(code=2)

    try:
        kind, validated = validate_target(normalized)
    except ValueError as exc:
        err_console.print(f"[red]Validation error: {exc}[/red]")
        if batch:
            return None, None
        raise typer.Exit(code=2)

    table = Table(title=f"ClientCaptain check: {normalized}", show_header=True, header_style="bold cyan")
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Details")

    payload: dict[str, str | None] = {"email": None, "domain": None, "ip": None}
    mx_status = spf_status = dmarc_status = ""
    if kind == "email":
        domain = validated.rsplit("@", 1)[-1].lower().rstrip(".")
        mx_status, spf_status, dmarc_status = add_dns_rows(table, domain)
        payload["email"] = validated
    elif kind == "domain":
        mx_status, spf_status, dmarc_status = add_dns_rows(table, validated)
        payload["domain"] = validated
    else:
        table.add_row("IP format", "PASS", validated)
        payload["ip"] = validated

    endpoint = f"{api_url.rstrip('/')}/v1/screen"
    api_error = False
    data: dict = {}
    verdict_value = "UNAVAILABLE"
    signal_rules: list[str] = []

    try:
        try:
            with httpx.Client(
                timeout=5.0,
                follow_redirects=True,
                headers={"User-Agent": f"clientcaptain-cli/{_get_version()}"},
            ) as client:
                response = post_with_retry(
                    client,
                    endpoint,
                    json=payload,
                    max_retries=max_retries,
                    backoff_factor=backoff_factor,
                )
                raise_for_api_error(response)
                data = response.json()
        except httpx.TimeoutException as exc:
            raise ClientCaptainTimeoutError(f"Request timed out: {exc}") from exc

        verdict = data.get("verdict") if isinstance(data, dict) else None
        if verdict not in VALID_VERDICTS:
            api_error = True
            verdict_value = "INVALID RESPONSE"
            table.add_row("Live threat API", "INVALID RESPONSE", "Missing or unrecognized verdict")
        else:
            verdict_value = verdict
            for signal in data.get("signals", []):
                rule = signal.get("rule")
                if rule:
                    signal_rules.append(str(rule))
                if rule == "disposable_email":
                    table.add_row("Disposable email", "FAIL", signal.get("email_domain", ""))
                elif rule == "ip_blocklist":
                    table.add_row(
                        "IP blocklist",
                        "FAIL",
                        f"{signal.get('network')} · {signal.get('source')} · {signal.get('hit_count')} hits",
                    )
            table.add_row("API verdict", verdict, endpoint)
    except ClientCaptainAuthError as exc:
        api_error = True
        verdict_value = "AUTH ERROR"
        table.add_row("Live threat API", "AUTH ERROR", str(exc))
    except ClientCaptainRateLimitError as exc:
        api_error = True
        verdict_value = "RATE LIMITED"
        detail = str(exc)
        if exc.retry_after is not None:
            detail = f"{detail} (retry after {exc.retry_after:g}s)"
        table.add_row("Live threat API", "RATE LIMITED", detail)
    except ClientCaptainTimeoutError as exc:
        api_error = True
        verdict_value = "TIMEOUT"
        table.add_row("Live threat API", "TIMEOUT", str(exc))
    except (ClientCaptainError, httpx.RequestError, ValueError) as exc:
        api_error = True
        table.add_row("Live threat API", "UNAVAILABLE", str(exc))

    if not json_output and not csv_output:
        console.print(table)
    csv_row = {
        "target": normalized,
        "type": kind,
        "mx": mx_status,
        "spf": spf_status,
        "dmarc": dmarc_status,
        "verdict": verdict_value,
        "signals": ";".join(signal_rules),
    }
    return (None if api_error else data), csv_row

@app.command()
def check(
    
    target: str = typer.Argument(None, help="Email, domain, IPv4, or IPv6 address"),
    file: Path | None = typer.Option(
        None,
        "--file",
        "-f",
        # Check that the file exists, is a file (not a directory), and is readable
        exists=True,
        dir_okay=False,
        readable=True,
        help="Path to a file containing a list of targets (one per line) to screen",
    ),
    json_output: bool = typer.Option(
        False, "--json", 
        "-j", 
        help="Print the raw JSON API response, or a JSON array with --file"
        ),
    csv_output: bool = typer.Option(
        False,
        "--csv",
        help="Print screening results as CSV (mutually exclusive with --json)",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        dir_okay=False,
        help="Write UTF-8 CSV or JSON results directly to a file",
    ),
    api_url: str = typer.Option(
        DEFAULT_API_URL,
        "--api-url",
        envvar="CLIENTCAPTAIN_API_URL",
        help="Screening API base URL (or set CLIENTCAPTAIN_API_URL)",
    ),
):

    # Exception handling for mutually exclusive options
    if (target is None and file is None) or (target is not None and file is not None):
        console.print("[red]Provide either a single TARGET or --file, not both.[/red]")
        raise typer.Exit(code=2)

    if json_output and csv_output:
        console.print("[red]Choose either --json or --csv, not both.[/red]")
        raise typer.Exit(code=2)

    if output is not None and not (json_output or csv_output):
        console.print("[red]--output requires --json or --csv.[/red]")
        raise typer.Exit(code=2)

    if (
        file is not None
        and output is not None
        and file.resolve() == output.resolve()
    ):
        err_console.print(
            "[red]Error: --output cannot point to the same file as --file.[/red]"
        )
        raise typer.Exit(code=2)

    if file is not None:
        targets = [
            line.strip()
            for line in file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    else:
        targets = [target]

    had_error = False
    results: list[dict] = []
    csv_rows: list[dict[str, str]] = []
    for item in targets:
        response, csv_row = _run_single_check(
            item, json_output, api_url, csv_output=csv_output, batch=file is not None
        )
        if csv_row is not None:
            csv_rows.append(csv_row)
        if response is None:
            had_error = True
        elif json_output:
            results.append(response)

    if csv_output:
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(csv_rows)
        rendered = buf.getvalue()
        if output is not None:
            try:
                output.write_text(rendered, encoding="utf-8", newline="\n")
            except OSError as exc:
                err_console.print(f"[red]Failed to write output file {output}: {exc}[/red]")
                raise typer.Exit(code=1) from exc
        else:
            typer.echo(rendered, nl=False)
    elif json_output and (file is not None or results):
        payload_out = results if file is not None else results[0]
        rendered = json.dumps(payload_out, indent=2)
        if output is not None:
            try:
                output.write_text(rendered + "\n", encoding="utf-8", newline="\n")
            except OSError as exc:
                err_console.print(f"[red]Failed to write output file {output}: {exc}[/red]")
                raise typer.Exit(code=1) from exc
        else:
            typer.echo(rendered)

    if had_error:
        raise typer.Exit(code=1)

if __name__ == "__main__":
    app()

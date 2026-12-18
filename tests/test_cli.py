import csv
import io
import json
import unittest
from unittest.mock import patch
import tempfile
from pathlib import Path

import httpx
from typer.testing import CliRunner

from clientcaptain import cli

HTTPX_CLIENT = httpx.Client
runner = CliRunner()


def install_mock_client(handler):
    transport = httpx.MockTransport(handler)
    return patch.object(
        cli.httpx,
        "Client",
        side_effect=lambda *args, **kwargs: HTTPX_CLIENT(
            *args,
            transport=transport,
            **kwargs,
        ),
    )


def run_json_batch(targets, handler):
    with tempfile.TemporaryDirectory() as tmpdir, install_mock_client(handler):
        batch_file = Path(tmpdir) / "targets.txt"
        batch_file.write_text(targets, encoding="utf-8")
        return runner.invoke(cli.app, ["check", "--file", str(batch_file), "--json"])


class TargetTypeTests(unittest.TestCase):
    def test_detects_email_domain_and_ip(self):
        self.assertEqual(cli.target_type("user@example.com"), "email")
        self.assertEqual(cli.target_type("example.com"), "domain")
        self.assertEqual(cli.target_type("2001:db8::1"), "ip")


class VersionFlagTests(unittest.TestCase):
    def test_version_flag_prints_installed_version_and_exits_zero(self):
        for flag in ("--version", "-V"):
            with self.subTest(flag=flag), patch.object(
                cli.importlib.metadata, "version", return_value="1.2.3"
            ):
                result = runner.invoke(cli.app, [flag])
                self.assertEqual(result.exit_code, 0, result.output)
                self.assertEqual(result.stdout, "clientcaptain 1.2.3\n")

    def test_version_flag_falls_back_to_dev_when_not_installed(self):
        with patch.object(
            cli.importlib.metadata,
            "version",
            side_effect=cli.importlib.metadata.PackageNotFoundError("clientcaptain"),
        ):
            result = runner.invoke(cli.app, ["--version"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(result.stdout, "clientcaptain dev\n")


class CheckCommandTests(unittest.TestCase):
    def test_user_agent_uses_installed_version_or_dev_fallback(self):
        for version in ("1.2.3", None):
            expected = version or "dev"

            def handler(request):
                self.assertEqual(request.headers["User-Agent"], f"clientcaptain-cli/{expected}")
                return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

            missing = cli.importlib.metadata.PackageNotFoundError("clientcaptain")
            with (
                self.subTest(version=version),
                patch.object(cli.importlib.metadata, "version", return_value=version,
                             side_effect=missing if version is None else None),
                install_mock_client(handler),
            ):
                result = runner.invoke(cli.app, ["check", "192.0.2.1"])
                self.assertEqual(result.exit_code, 0, result.exception)

    def test_domain_normalizes_payload_and_shows_dns_and_verdict(self):
        requests = []

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={"verdict": "FLAG", "signals": []})

        with (
            patch.object(cli, "resolve", return_value=("ok", ["record"])),
            install_mock_client(handler),
        ):
            result = runner.invoke(cli.app, ["check", " Example.COM. ", "--api-url", "https://local.test/"])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(len(requests), 1)
        self.assertEqual(str(requests[0].url), "https://local.test/v1/screen")
        self.assertEqual(
            json.loads(requests[0].content),
            {"email": None, "domain": "example.com", "ip": None},
        )
        self.assertIn("MX", result.output)
        self.assertIn("SPF", result.output)
        self.assertIn("DMARC", result.output)
        self.assertIn("FLAG", result.output)

    def test_email_shows_known_signals(self):
        def handler(request):
            return httpx.Response(
                200,
                json={
                    "verdict": "BLOCK",
                    "signals": [
                        {"rule": "disposable_email", "email_domain": "tempmail.com"},
                    ],
                },
            )

        with (
            patch.object(cli, "resolve", return_value=("absent", [])),
            install_mock_client(handler),
        ):
            result = runner.invoke(cli.app, ["check", "user@tempmail.com"])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Disposable email", result.output)
        self.assertIn("tempmail.com", result.output)
        self.assertIn("BLOCK", result.output)

    def test_email_normalizes_domain_and_preserves_local_part_in_payload(self):
        requests = []

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with (
            patch.object(cli, "resolve", return_value=("ok", ["record"])),
            install_mock_client(handler),
        ):
            result = runner.invoke(cli.app, ["check", " User@EXAMPLE.COM. "])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(
            json.loads(requests[0].content),
            {"email": "User@example.com", "domain": None, "ip": None},
        )

    def test_ip_is_canonicalized_in_payload(self):
        requests = []

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with install_mock_client(handler):
            result = runner.invoke(cli.app, ["check", "2001:0db8::1"])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(
            json.loads(requests[0].content),
            {"email": None, "domain": None, "ip": "2001:db8::1"},
        )

    def test_json_option_outputs_api_response(self):
        response_data = {"verdict": "ALLOW", "signals": []}

        with (
            patch.object(cli, "resolve", return_value=("ok", ["record"])),
            install_mock_client(lambda request: httpx.Response(200, json=response_data)),
        ):
            result = runner.invoke(cli.app, ["check", "example.com", "--json"])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(result.stdout, json.dumps(response_data, indent=2) + "\n")

    def test_empty_target_is_rejected_without_request(self):
        result = runner.invoke(cli.app, ["check", "   "])

        self.assertEqual(result.exit_code, 2)
        self.assertIn("Target cannot be empty", result.output)

    def test_dns_errors_are_reported_as_unavailable(self):
        def handler(request):
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with (
            patch.object(cli, "resolve", return_value=("error", [])),
            install_mock_client(handler),
        ):
            result = runner.invoke(cli.app, ["check", "example.com"])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("UNAVAILABLE", result.output)

    def test_api_unavailability_returns_nonzero(self):
        def handler(request):
            raise httpx.ConnectError("service offline", request=request)

        with patch("clientcaptain.sdk.time.sleep"), install_mock_client(handler):
            result = runner.invoke(cli.app, ["check", "127.0.0.1"])

        self.assertEqual(result.exit_code, 1)
        self.assertIn("UNAVAILABLE", result.output)

    def test_invalid_api_verdict_returns_nonzero(self):
        with install_mock_client(
            lambda request: httpx.Response(200, json={"signals": []})
        ):
            result = runner.invoke(cli.app, ["check", "127.0.0.1"])

        self.assertEqual(result.exit_code, 1)
        self.assertIn("INVALID RESPONSE", result.output)

    def test_file_screens_multiple_targets_and_ignores_comments(self):
        requests = []

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with tempfile.TemporaryDirectory() as tmpdir:
            batch_file = Path(tmpdir) / "targets.txt"
            batch_file.write_text(
                "# Comment line\n\nuser@example.com\n  example.org  \n8.8.8.8\n",
                encoding="utf-8",
            )

            with (
                patch("clientcaptain.sdk.time.sleep"),
                patch.object(cli, "resolve", return_value=("ok", ["record"])),
                install_mock_client(handler),
            ):
                result = runner.invoke(cli.app, ["check", "--file", str(batch_file)])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(len(requests), 3)
        self.assertEqual(
            [json.loads(req.content) for req in requests],
            [
                {"email": "user@example.com", "domain": None, "ip": None},
                {"email": None, "domain": "example.org", "ip": None},
                {"email": None, "domain": None, "ip": "8.8.8.8"},
            ],
        )

    def test_file_json_outputs_one_array_in_input_order(self):
        responses = {
            "192.0.2.1": {"verdict": "FLAG", "signals": []},
            "192.0.2.2": {"verdict": "ALLOW", "signals": []},
        }

        def handler(request):
            return httpx.Response(200, json=responses[json.loads(request.content)["ip"]])

        result = run_json_batch("192.0.2.1\n# Ignore this line\n192.0.2.2\n", handler)

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(json.loads(result.stdout), list(responses.values()))
        self.assertEqual(result.stdout, json.dumps(list(responses.values()), indent=2) + "\n")

    def test_csv_option_rejects_combination_with_json(self):
        result = runner.invoke(cli.app, ["check", "example.com", "--json", "--csv"])
        self.assertEqual(result.exit_code, 2)
        self.assertIn("--json", result.output)
        self.assertIn("--csv", result.output)

    def test_file_csv_outputs_header_and_rows_for_email_domain_and_ip(self):
        def handler(request):
            body = json.loads(request.content)
            if body["email"]:
                return httpx.Response(
                    200,
                    json={
                        "verdict": "BLOCK",
                        "signals": [{"rule": "disposable_email", "email_domain": "tempmail.com"}],
                    },
                )
            if body["domain"]:
                return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})
            return httpx.Response(
                200,
                json={
                    "verdict": "FLAG",
                    "signals": [{"rule": "ip_blocklist", "network": "192.0.2.0/24"}],
                },
            )

        def fake_resolve(domain, record):
            if record == "MX":
                return "ok", ["10 mail.example.com."]
            if record == "TXT" and domain.startswith("_dmarc."):
                return "ok", ["v=DMARC1; p=reject"]
            return "ok", ["v=spf1 -all"]

        with tempfile.TemporaryDirectory() as tmpdir:
            batch_file = Path(tmpdir) / "targets.txt"
            batch_file.write_text(
                "# Header comment\nuser@tempmail.com\nexample.com\n192.0.2.1\n",
                encoding="utf-8",
            )
            with (
                patch.object(cli, "resolve", side_effect=fake_resolve),
                install_mock_client(handler),
            ):
                result = runner.invoke(cli.app, ["check", "--file", str(batch_file), "--csv"])

        self.assertEqual(result.exit_code, 0, result.output)
        rows = list(csv.DictReader(io.StringIO(result.stdout)))
        self.assertEqual(
            rows,
            [
                {
                    "target": "user@tempmail.com",
                    "type": "email",
                    "mx": "PASS",
                    "spf": "PASS",
                    "dmarc": "PASS",
                    "verdict": "BLOCK",
                    "signals": "disposable_email",
                },
                {
                    "target": "example.com",
                    "type": "domain",
                    "mx": "PASS",
                    "spf": "PASS",
                    "dmarc": "PASS",
                    "verdict": "ALLOW",
                    "signals": "",
                },
                {
                    "target": "192.0.2.1",
                    "type": "ip",
                    "mx": "",
                    "spf": "",
                    "dmarc": "",
                    "verdict": "FLAG",
                    "signals": "ip_blocklist",
                },
            ],
        )

    def test_file_json_outputs_successes_after_a_failed_check(self):
        response_data = {"verdict": "ALLOW", "signals": []}

        def handler(request):
            if json.loads(request.content)["ip"] == "192.0.2.1":
                return httpx.Response(429, json={"detail": "Rate limit reached"})
            return httpx.Response(200, json=response_data)

        with patch("clientcaptain.sdk.time.sleep"):
            result = run_json_batch("192.0.2.1\n192.0.2.2\n", handler)

        self.assertEqual(result.exit_code, 1, result.output)
        self.assertEqual(json.loads(result.stdout), [response_data])

    def test_file_json_outputs_empty_array_without_targets(self):
        def handler(request):
            self.fail("Empty batch made an HTTP request")

        result = run_json_batch("# No targets\n \n", handler)

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(json.loads(result.stdout), [])

    def test_rejects_both_target_and_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            batch_file = Path(tmpdir) / "targets.txt"
            batch_file.write_text("example.com\n", encoding="utf-8")

            result = runner.invoke(cli.app, ["check", "example.com", "--file", str(batch_file)])

        self.assertEqual(result.exit_code, 2)
        self.assertIn("not both", result.output)

    def test_rejects_neither_target_nor_file(self):
        result = runner.invoke(cli.app, ["check"])

        self.assertEqual(result.exit_code, 2)
        self.assertIn("Provide either", result.output)

    def test_file_propagates_nonzero_exit_when_any_target_fails(self):
        def handler(request):
            payload = json.loads(request.content)
            if payload["ip"] == "127.0.0.1":
                raise httpx.ConnectError("service offline", request=request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with tempfile.TemporaryDirectory() as tmpdir:
            batch_file = Path(tmpdir) / "targets.txt"
            batch_file.write_text("example.com\n127.0.0.1\n", encoding="utf-8")

            with (
                patch("clientcaptain.sdk.time.sleep"),
                patch.object(cli, "resolve", return_value=("ok", ["record"])),
                install_mock_client(handler),
            ):
                result = runner.invoke(cli.app, ["check", "--file", str(batch_file)])

        self.assertEqual(result.exit_code, 1)
        self.assertIn("ALLOW", result.output)
        self.assertIn("UNAVAILABLE", result.output)

    def test_single_invalid_target_exits_two_without_http_or_dns(self):
        invalid_targets = [
            "not-an-email",
            "999.999.999.999",
            "http://example.com",
            "user@",
            "@domain.com",
            "foo..bar.com",
            "localhost",
            "bad target.com",
        ]
        for bad_target in invalid_targets:
            with (
                self.subTest(target=bad_target),
                patch.object(cli, "resolve") as mock_resolve,
                patch.object(cli.httpx, "Client") as mock_client,
            ):
                result = runner.invoke(cli.app, ["check", bad_target])

            self.assertEqual(result.exit_code, 2, result.output)
            self.assertIn("Validation error", result.output)
            mock_resolve.assert_not_called()
            mock_client.assert_not_called()

    def test_file_batch_skips_invalid_lines_and_screens_valid_targets(self):
        requests = []

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with tempfile.TemporaryDirectory() as tmpdir:
            batch_file = Path(tmpdir) / "targets.txt"
            batch_file.write_text(
                "http://example.com\nuser@example.com\n999.999.999.999\n8.8.8.8\n",
                encoding="utf-8",
            )
            with (
                patch.object(cli, "resolve", return_value=("ok", ["record"])),
                install_mock_client(handler),
            ):
                result = runner.invoke(cli.app, ["check", "--file", str(batch_file), "--json"])

        self.assertEqual(result.exit_code, 1, result.output)
        self.assertEqual(len(requests), 2)
        self.assertEqual(
            [json.loads(req.content) for req in requests],
            [
                {"email": "user@example.com", "domain": None, "ip": None},
                {"email": None, "domain": None, "ip": "8.8.8.8"},
            ],
        )
        self.assertEqual(json.loads(result.stdout), [{"verdict": "ALLOW", "signals": []}] * 2)

    def test_cli_handles_auth_rate_limit_timeout_and_5xx_cleanly(self):
        cases = [
            ("auth", lambda req: httpx.Response(401, json={"detail": "bad key"}), "AUTH ERROR"),
            (
                "rate_limit",
                lambda req: httpx.Response(429, headers={"Retry-After": "30"}, json={"detail": "limit"}),
                "RATE LIMITED",
            ),
            ("5xx", lambda req: httpx.Response(503, json={"detail": "offline"}), "UNAVAILABLE"),
        ]
        for label, handler, expected in cases:
            with (
                self.subTest(case=label),
                patch("clientcaptain.sdk.time.sleep"),
                install_mock_client(handler),
            ):
                result = runner.invoke(cli.app, ["check", "127.0.0.1"])
            self.assertEqual(result.exit_code, 1, result.output)
            self.assertIn(expected, result.output)
            self.assertNotIn("Traceback", result.output)

        def timeout_handler(req):
            raise httpx.ReadTimeout("timed out", request=req)

        with patch("clientcaptain.sdk.time.sleep"), install_mock_client(timeout_handler):
            result = runner.invoke(cli.app, ["check", "127.0.0.1"])
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn("TIMEOUT", result.output)
        self.assertNotIn("Traceback", result.output)

    def test_cli_retries_transient_errors_and_recovers(self):
        attempts = 0

        def handler(request):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ConnectError("temporary disconnect", request=request)
            if attempts == 2:
                return httpx.Response(503, json={"detail": "unavailable"})
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with patch("clientcaptain.sdk.time.sleep") as mock_sleep, install_mock_client(handler):
            result = runner.invoke(cli.app, ["check", "127.0.0.1", "--json"])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(json.loads(result.stdout), {"verdict": "ALLOW", "signals": []})
        self.assertEqual(attempts, 3)
        self.assertEqual([call.args[0] for call in mock_sleep.call_args_list], [0.5, 1.0])

    def test_cli_batch_recovers_from_transient_429_without_failing_run(self):
        seen: dict[str, int] = {}

        def handler(request):
            ip = json.loads(request.content)["ip"]
            seen[ip] = seen.get(ip, 0) + 1
            if ip == "192.0.2.1" and seen[ip] == 1:
                return httpx.Response(429, json={"detail": "rate limit"})
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with patch("clientcaptain.sdk.time.sleep") as mock_sleep:
            result = run_json_batch("192.0.2.1\n192.0.2.2\n", handler)

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(json.loads(result.stdout), [{"verdict": "ALLOW", "signals": []}] * 2)
        self.assertEqual(seen, {"192.0.2.1": 2, "192.0.2.2": 1})
        mock_sleep.assert_called_once_with(0.5)

    def test_cli_does_not_retry_non_transient_4xx(self):
        for status, expected in ((400, "UNAVAILABLE"), (401, "AUTH ERROR")):
            attempts = 0

            def handler(request, status_code=status):
                nonlocal attempts
                attempts += 1
                return httpx.Response(status_code, json={"detail": "rejected"})

            with (
                self.subTest(status=status),
                patch("clientcaptain.sdk.time.sleep") as mock_sleep,
                install_mock_client(handler),
            ):
                result = runner.invoke(cli.app, ["check", "127.0.0.1"])

            self.assertEqual(result.exit_code, 1, result.output)
            self.assertIn(expected, result.output)
            self.assertEqual(attempts, 1)
            mock_sleep.assert_not_called()

    def test_cli_exhausts_retries_on_persistent_503(self):
        attempts = 0

        def handler(request):
            nonlocal attempts
            attempts += 1
            return httpx.Response(503, json={"detail": "offline"})

        with patch("clientcaptain.sdk.time.sleep") as mock_sleep, install_mock_client(handler):
            result = runner.invoke(cli.app, ["check", "127.0.0.1"])

        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn("UNAVAILABLE", result.output)
        self.assertEqual(attempts, 4)
        self.assertEqual([call.args[0] for call in mock_sleep.call_args_list], [0.5, 1.0, 2.0])

    def test_output_flag_writes_single_json_result_to_file(self):
        response_data = {"verdict": "ALLOW", "signals": []}

        with (
            tempfile.TemporaryDirectory() as tmpdir,
            patch.object(cli, "resolve", return_value=("ok", ["record"])),
            install_mock_client(lambda request: httpx.Response(200, json=response_data)),
        ):
            out_path = Path(tmpdir) / "result.json"
            result = runner.invoke(
                cli.app, ["check", "user@example.com", "--json", "--output", str(out_path)]
            )
            self.assertEqual(result.exit_code, 0, result.output)
            self.assertEqual(result.stdout, "")
            self.assertEqual(out_path.read_text(encoding="utf-8"), json.dumps(response_data, indent=2) + "\n")

    def test_output_flag_writes_batch_csv_results_to_file(self):
        responses = {
            "192.0.2.1": {"verdict": "ALLOW", "signals": []},
            "192.0.2.2": {
                "verdict": "BLOCK",
                "signals": [{"rule": "ip_blocklist", "network": "192.0.2.0/24", "source": "feed", "hit_count": 3}],
            },
        }

        def handler(request):
            ip = json.loads(request.content)["ip"]
            return httpx.Response(200, json=responses[ip])

        with tempfile.TemporaryDirectory() as tmpdir, install_mock_client(handler):
            batch_file = Path(tmpdir) / "targets.txt"
            batch_file.write_text("192.0.2.1\n192.0.2.2\n", encoding="utf-8")
            out_path = Path(tmpdir) / "results.csv"

            result = runner.invoke(
                cli.app, ["check", "--file", str(batch_file), "--csv", "-o", str(out_path)]
            )

            self.assertEqual(result.exit_code, 0, result.output)
            self.assertEqual(result.stdout, "")
            rows = list(csv.DictReader(io.StringIO(out_path.read_text(encoding="utf-8"))))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["target"], "192.0.2.1")
            self.assertEqual(rows[0]["verdict"], "ALLOW")
            self.assertEqual(rows[1]["target"], "192.0.2.2")
            self.assertEqual(rows[1]["verdict"], "BLOCK")
            self.assertEqual(rows[1]["signals"], "ip_blocklist")

    def test_output_flag_writes_batch_json_array_to_file(self):
        responses = {
            "192.0.2.1": {"verdict": "FLAG", "signals": []},
            "192.0.2.2": {"verdict": "ALLOW", "signals": []},
        }

        def handler(request):
            return httpx.Response(200, json=responses[json.loads(request.content)["ip"]])

        with tempfile.TemporaryDirectory() as tmpdir, install_mock_client(handler):
            batch_file = Path(tmpdir) / "targets.txt"
            batch_file.write_text("192.0.2.1\n192.0.2.2\n", encoding="utf-8")
            out_path = Path(tmpdir) / "results.json"

            result = runner.invoke(
                cli.app, ["check", "--file", str(batch_file), "--json", "-o", str(out_path)]
            )

            self.assertEqual(result.exit_code, 0, result.output)
            self.assertEqual(result.stdout, "")
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), list(responses.values()))

    def test_output_flag_requires_json_or_csv(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "results.txt"
            result = runner.invoke(cli.app, ["check", "192.0.2.1", "-o", str(out_path)])
            self.assertEqual(result.exit_code, 2)
            self.assertIn("--output", result.output)
            self.assertFalse(out_path.exists())

    def test_output_same_as_input_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            batch_file = Path(tmpdir) / "targets.txt"
            batch_file.write_text("192.0.2.1\n", encoding="utf-8")
            result = runner.invoke(
                cli.app,
                ["check", "--file", str(batch_file), "--csv", "-o", str(batch_file)],
            )
            self.assertEqual(result.exit_code, 2)
            self.assertIn(
                "Error: --output cannot point to the same file as --file.",
                result.output,
            )
            self.assertEqual(batch_file.read_text(encoding="utf-8"), "192.0.2.1\n")

    def test_output_relative_alias_of_input_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            batch_file = Path(tmpdir) / "targets.txt"
            batch_file.write_text("192.0.2.1\n", encoding="utf-8")
            alias = Path(tmpdir) / "." / "targets.txt"
            result = runner.invoke(
                cli.app,
                ["check", "--file", str(batch_file), "--json", "-o", str(alias)],
            )
            self.assertEqual(result.exit_code, 2)
            self.assertEqual(batch_file.read_text(encoding="utf-8"), "192.0.2.1\n")

    def test_output_symlink_to_input_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            batch_file = Path(tmpdir) / "targets.txt"
            batch_file.write_text("192.0.2.1\n", encoding="utf-8")
            link = Path(tmpdir) / "link.txt"
            try:
                link.symlink_to(batch_file)
            except OSError:
                self.skipTest("symlinks not available")
            result = runner.invoke(
                cli.app,
                ["check", "--file", str(batch_file), "--csv", "-o", str(link)],
            )
            self.assertEqual(result.exit_code, 2)
            self.assertEqual(batch_file.read_text(encoding="utf-8"), "192.0.2.1\n")

    def test_output_flag_reports_write_failure_cleanly(self):
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            install_mock_client(lambda request: httpx.Response(200, json={"verdict": "ALLOW", "signals": []})),
        ):
            missing_parent = Path(tmpdir) / "no-such-dir" / "results.json"
            result = runner.invoke(
                cli.app, ["check", "192.0.2.1", "--json", "-o", str(missing_parent)]
            )
            self.assertEqual(result.exit_code, 1)
            self.assertIn("Failed to write output file", result.output)

if __name__ == "__main__":
    unittest.main()

import json
import unittest
from unittest.mock import patch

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


class TargetTypeTests(unittest.TestCase):
    def test_detects_email_domain_and_ip(self):
        self.assertEqual(cli.target_type("user@example.com"), "email")
        self.assertEqual(cli.target_type("example.com"), "domain")
        self.assertEqual(cli.target_type("2001:db8::1"), "ip")


class CheckCommandTests(unittest.TestCase):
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
        self.assertEqual(json.loads(result.output), response_data)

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

        with install_mock_client(handler):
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


if __name__ == "__main__":
    unittest.main()
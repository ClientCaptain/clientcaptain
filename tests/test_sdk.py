import asyncio
import importlib.metadata
import unittest
from unittest.mock import patch

import httpx

from clientcaptain import (
    ClientCaptain,
    ClientCaptainAPIError,
    ClientCaptainAuthError,
    ClientCaptainError,
    ClientCaptainRateLimitError,
    ClientCaptainTimeoutError,
)

HTTPX_CLIENT = httpx.Client
HTTPX_ASYNC_CLIENT = httpx.AsyncClient


def install_mock_client(handler):
    transport = httpx.MockTransport(handler)
    return patch(
        "clientcaptain.sdk.httpx.Client",
        side_effect=lambda *args, **kwargs: HTTPX_CLIENT(
            *args,
            transport=transport,
            **kwargs,
        ),
    )


def install_mock_async_client(handler):
    transport = httpx.MockTransport(handler)
    return patch(
        "clientcaptain.sdk.httpx.AsyncClient",
        side_effect=lambda *args, **kwargs: HTTPX_ASYNC_CLIENT(
            *args,
            transport=transport,
            **kwargs,
        ),
    )


class ClientCaptainTests(unittest.TestCase):
    def test_screen_posts_normalized_payload_and_returns_response(self):
        requests = []
        response_data = {"verdict": "ALLOW", "signals": []}

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json=response_data)

        client = ClientCaptain(base_url="https://local.test/", timeout=3.0)
        with install_mock_client(handler):
            result = client.screen(domain=" Example.COM. ")

        self.assertEqual(result, response_data)
        self.assertEqual(str(requests[0].url), "https://local.test/v1/screen")
        self.assertEqual(
            requests[0].read(),
            b'{"email":null,"domain":"example.com","ip":null}',
        )
        self.assertEqual(
            requests[0].headers["user-agent"],
            f"clientcaptain-python/{importlib.metadata.version('clientcaptain')}",
        )
        self.assertNotIn("authorization", requests[0].headers)

    def test_screen_sends_bearer_token_when_api_key_set(self):
        requests = []

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        client = ClientCaptain(api_key="  cc_live_test  ")
        with install_mock_client(handler):
            client.screen(ip="127.0.0.1")

        self.assertEqual(requests[0].headers["authorization"], "Bearer cc_live_test")

    def test_screen_rejects_empty_payload_before_request(self):
        with self.assertRaisesRegex(ValueError, "At least one"):
            ClientCaptain().screen()

    def test_screen_rejects_invalid_api_response(self):
        with install_mock_client(
            lambda request: httpx.Response(200, json={"signals": []})
        ):
            with self.assertRaisesRegex(ValueError, "Invalid response"):
                ClientCaptain().screen(ip="127.0.0.1")

    def test_screen_raises_api_error_on_5xx_status(self):
        with install_mock_client(
            lambda request: httpx.Response(503, json={"detail": "offline"})
        ):
            with self.assertRaises(ClientCaptainAPIError) as ctx:
                ClientCaptain().screen(ip="127.0.0.1")
        self.assertIsInstance(ctx.exception, ClientCaptainError)
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.detail, "offline")

    def test_screen_raises_auth_error_on_401_and_403(self):
        for status in (401, 403):
            with (
                self.subTest(status=status),
                install_mock_client(
                    lambda request, s=status: httpx.Response(s, json={"detail": "unauthorized"})
                ),
            ):
                with self.assertRaises(ClientCaptainAuthError) as ctx:
                    ClientCaptain().screen(ip="127.0.0.1")
                self.assertEqual(ctx.exception.status_code, status)
                self.assertEqual(ctx.exception.detail, "unauthorized")

    def test_screen_raises_rate_limit_error_with_and_without_retry_after(self):
        with install_mock_client(
            lambda request: httpx.Response(
                429, headers={"Retry-After": "12.5"}, json={"detail": "slow down"}
            )
        ):
            with self.assertRaises(ClientCaptainRateLimitError) as ctx:
                ClientCaptain().screen(ip="127.0.0.1")
        self.assertEqual(ctx.exception.status_code, 429)
        self.assertEqual(ctx.exception.retry_after, 12.5)

        with install_mock_client(lambda request: httpx.Response(429, json={"detail": "limit"})):
            with self.assertRaises(ClientCaptainRateLimitError) as ctx:
                ClientCaptain().screen(ip="127.0.0.1")
        self.assertIsNone(ctx.exception.retry_after)

    def test_screen_raises_timeout_error_sync_and_async(self):
        def timeout_handler(request):
            raise httpx.ReadTimeout("timed out", request=request)

        with install_mock_client(timeout_handler):
            with self.assertRaises(ClientCaptainTimeoutError):
                ClientCaptain().screen(ip="127.0.0.1")

        async def run():
            with install_mock_async_client(timeout_handler):
                return await ClientCaptain().screen_async(ip="127.0.0.1")

        with self.assertRaises(ClientCaptainTimeoutError):
            asyncio.run(run())

    def test_screen_async_raises_typed_http_errors(self):
        async def run(status):
            with install_mock_async_client(
                lambda request: httpx.Response(status, headers={"Retry-After": "5"}, json={"detail": "err"})
            ):
                return await ClientCaptain().screen_async(ip="127.0.0.1")

        with self.assertRaises(ClientCaptainAuthError):
            asyncio.run(run(401))
        with self.assertRaises(ClientCaptainRateLimitError) as ctx:
            asyncio.run(run(429))
        self.assertEqual(ctx.exception.retry_after, 5.0)
        with self.assertRaises(ClientCaptainAPIError) as api_ctx:
            asyncio.run(run(502))
        self.assertEqual(api_ctx.exception.status_code, 502)

    def test_screen_async_posts_payload_and_returns_response(self):
        requests = []
        response_data = {"verdict": "FLAG", "signals": []}

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json=response_data)

        async def run():
            with install_mock_async_client(handler):
                return await ClientCaptain().screen_async(email="user@example.com")

        result = asyncio.run(run())
        self.assertEqual(result, response_data)
        self.assertEqual(
            requests[0].read(),
            b'{"email":"user@example.com","domain":null,"ip":null}',
        )

    def test_screen_async_rejects_empty_payload(self):
        async def run():
            return await ClientCaptain().screen_async()

        with self.assertRaisesRegex(ValueError, "At least one"):
            asyncio.run(run())

    def test_screen_rejects_invalid_primitives_without_http_request(self):
        invalid_cases = [
            {"email": "not-an-email"},
            {"email": "user@"},
            {"email": "@domain.com"},
            {"email": "user@localhost"},
            {"email": "user name@example.com"},
            {"domain": "localhost"},
            {"domain": "http://example.com"},
            {"domain": "foo..bar.com"},
            {"domain": "-example.com"},
            {"domain": "example.com.."},
            {"domain": "999.999.999.999"},
            {"ip": "999.999.999.999"},
            {"ip": "not-an-ip"},
        ]
        for kwargs in invalid_cases:
            with self.subTest(kwargs=kwargs), patch("clientcaptain.sdk.httpx.Client") as mock_client:
                with self.assertRaises(ValueError):
                    ClientCaptain().screen(**kwargs)
                mock_client.assert_not_called()

    def test_screen_async_rejects_invalid_primitives_without_http_request(self):
        async def run():
            return await ClientCaptain().screen_async(email="bad@", ip="999.999.999.999")

        with patch("clientcaptain.sdk.httpx.AsyncClient") as mock_client:
            with self.assertRaises(ValueError):
                asyncio.run(run())
            mock_client.assert_not_called()

    def test_screen_accepts_ipv6_and_canonicalizes_ip(self):
        requests = []

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with install_mock_client(handler):
            ClientCaptain().screen(ip="2001:0db8::1")

        self.assertEqual(
            requests[0].read(),
            b'{"email":null,"domain":null,"ip":"2001:db8::1"}',
        )

class UserAgentTests(unittest.TestCase):
    def _sent_user_agent(self, client):
        requests = []

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with install_mock_client(handler):
            client.screen(domain="example.com")
        return requests[0].headers["user-agent"]

    def test_default_user_agent_uses_installed_version(self):
        with patch("clientcaptain.sdk.importlib.metadata.version", return_value="2.3.4"):
            client = ClientCaptain(base_url="https://local.test")
        self.assertEqual(self._sent_user_agent(client), "clientcaptain-python/2.3.4")

    def test_user_agent_falls_back_to_dev_when_metadata_is_missing(self):
        with patch(
            "clientcaptain.sdk.importlib.metadata.version",
            side_effect=importlib.metadata.PackageNotFoundError,
        ):
            client = ClientCaptain(base_url="https://local.test")
        self.assertEqual(self._sent_user_agent(client), "clientcaptain-python/dev")

    def test_caller_user_agent_is_kept_in_any_case(self):
        for name in ("User-Agent", "user-agent", "USER-AGENT"):
            with self.subTest(name=name):
                client = ClientCaptain(base_url="https://local.test", headers={name: "my-app/9"})
                self.assertEqual(self._sent_user_agent(client), "my-app/9")
                self.assertEqual(len([h for h in client.headers if h.lower() == "user-agent"]), 1)

    def test_async_requests_send_the_default_user_agent(self):
        seen = []

        def handler(request):
            seen.append(request.headers["user-agent"])
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        client = ClientCaptain(base_url="https://local.test")
        with install_mock_async_client(handler):
            asyncio.run(client.screen_async(domain="example.com"))
        self.assertTrue(seen[0].startswith("clientcaptain-python/"))

if __name__ == "__main__":
    unittest.main()
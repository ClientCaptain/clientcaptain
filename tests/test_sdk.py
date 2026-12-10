import asyncio
import importlib.metadata
import unittest
from unittest.mock import AsyncMock, patch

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
        with (
            patch("clientcaptain.sdk.time.sleep"),
            install_mock_client(
                lambda request: httpx.Response(503, json={"detail": "offline"})
            ),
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
        with (
            patch("clientcaptain.sdk.time.sleep"),
            install_mock_client(
                lambda request: httpx.Response(
                    429, headers={"Retry-After": "12.5"}, json={"detail": "slow down"}
                )
            ),
        ):
            with self.assertRaises(ClientCaptainRateLimitError) as ctx:
                ClientCaptain().screen(ip="127.0.0.1")
        self.assertEqual(ctx.exception.status_code, 429)
        self.assertEqual(ctx.exception.retry_after, 12.5)

        with (
            patch("clientcaptain.sdk.time.sleep"),
            install_mock_client(lambda request: httpx.Response(429, json={"detail": "limit"})),
        ):
            with self.assertRaises(ClientCaptainRateLimitError) as ctx:
                ClientCaptain().screen(ip="127.0.0.1")
        self.assertIsNone(ctx.exception.retry_after)

    def test_screen_raises_timeout_error_sync_and_async(self):
        def timeout_handler(request):
            raise httpx.ReadTimeout("timed out", request=request)

        with patch("clientcaptain.sdk.time.sleep"), install_mock_client(timeout_handler):
            with self.assertRaises(ClientCaptainTimeoutError):
                ClientCaptain().screen(ip="127.0.0.1")

        async def run():
            with (
                patch("clientcaptain.sdk.asyncio.sleep", new_callable=AsyncMock),
                install_mock_async_client(timeout_handler),
            ):
                return await ClientCaptain().screen_async(ip="127.0.0.1")

        with self.assertRaises(ClientCaptainTimeoutError):
            asyncio.run(run())

    def test_screen_async_raises_typed_http_errors(self):
        async def run(status):
            with (
                patch("clientcaptain.sdk.asyncio.sleep", new_callable=AsyncMock),
                install_mock_async_client(
                    lambda request: httpx.Response(status, headers={"Retry-After": "5"}, json={"detail": "err"})
                ),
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

    def test_screen_normalizes_email_domain_while_preserving_local_part(self):
        sync_requests = []

        def sync_handler(request):
            sync_requests.append(request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        with install_mock_client(sync_handler):
            ClientCaptain().screen(email=" User@EXAMPLE.COM. ")

        self.assertEqual(
            sync_requests[0].read(),
            b'{"email":"User@example.com","domain":null,"ip":null}',
        )

        async_requests = []

        def async_handler(request):
            async_requests.append(request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        async def run():
            with install_mock_async_client(async_handler):
                return await ClientCaptain().screen_async(email=" User@EXAMPLE.COM. ")

        asyncio.run(run())
        self.assertEqual(
            async_requests[0].read(),
            b'{"email":"User@example.com","domain":null,"ip":null}',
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


class RetryTests(unittest.TestCase):
    def test_rejects_negative_retry_configuration(self):
        with self.assertRaisesRegex(ValueError, "max_retries"):
            ClientCaptain(max_retries=-1)
        with self.assertRaisesRegex(ValueError, "backoff_factor"):
            ClientCaptain(backoff_factor=-0.1)

    def test_sync_retries_transient_http_statuses_with_exponential_backoff(self):
        for status in (429, 502, 503, 504):
            attempts = 0

            def handler(request, status_code=status):
                nonlocal attempts
                attempts += 1
                if attempts <= 2:
                    return httpx.Response(status_code, json={"detail": "temporary"})
                return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

            with (
                self.subTest(status=status),
                patch("clientcaptain.sdk.time.sleep") as mock_sleep,
                install_mock_client(handler),
            ):
                result = ClientCaptain(max_retries=3, backoff_factor=0.5).screen(ip="127.0.0.1")

            self.assertEqual(result, {"verdict": "ALLOW", "signals": []})
            self.assertEqual(attempts, 3)
            self.assertEqual(
                [call.args[0] for call in mock_sleep.call_args_list],
                [0.5, 1.0],
            )

    def test_sync_retries_connect_and_timeout_errors_until_recovery(self):
        for exc_cls in (httpx.ConnectError, httpx.ReadTimeout):
            attempts = 0

            def handler(request, error_type=exc_cls):
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise error_type("transient failure", request=request)
                return httpx.Response(200, json={"verdict": "FLAG", "signals": []})

            with (
                self.subTest(error=exc_cls.__name__),
                patch("clientcaptain.sdk.time.sleep") as mock_sleep,
                install_mock_client(handler),
            ):
                result = ClientCaptain(max_retries=2, backoff_factor=0.25).screen(ip="127.0.0.1")

            self.assertEqual(result, {"verdict": "FLAG", "signals": []})
            self.assertEqual(attempts, 2)
            mock_sleep.assert_called_once_with(0.25)

    def test_sync_exhausts_max_retries_and_raises_typed_errors(self):
        attempts = 0

        def rate_limit_handler(request):
            nonlocal attempts
            attempts += 1
            return httpx.Response(429, headers={"Retry-After": "9"}, json={"detail": "slow down"})

        with (
            patch("clientcaptain.sdk.time.sleep") as mock_sleep,
            install_mock_client(rate_limit_handler),
        ):
            with self.assertRaises(ClientCaptainRateLimitError) as ctx:
                ClientCaptain(max_retries=3, backoff_factor=0.5).screen(ip="127.0.0.1")

        self.assertEqual(attempts, 4)
        self.assertEqual(ctx.exception.retry_after, 9.0)
        self.assertEqual(
            [call.args[0] for call in mock_sleep.call_args_list],
            [0.5, 1.0, 2.0],
        )

        connect_attempts = 0

        def connect_handler(request):
            nonlocal connect_attempts
            connect_attempts += 1
            raise httpx.ConnectError("still offline", request=request)

        with (
            patch("clientcaptain.sdk.time.sleep") as mock_sleep,
            install_mock_client(connect_handler),
        ):
            with self.assertRaises(ClientCaptainAPIError):
                ClientCaptain(max_retries=2, backoff_factor=0.5).screen(ip="127.0.0.1")

        self.assertEqual(connect_attempts, 3)
        self.assertEqual(
            [call.args[0] for call in mock_sleep.call_args_list],
            [0.5, 1.0],
        )

    def test_sync_does_not_retry_non_transient_status_codes(self):
        for status, expected_exc in (
            (400, ClientCaptainAPIError),
            (401, ClientCaptainAuthError),
            (403, ClientCaptainAuthError),
            (404, ClientCaptainAPIError),
            (500, ClientCaptainAPIError),
        ):
            attempts = 0

            def handler(request, status_code=status):
                nonlocal attempts
                attempts += 1
                return httpx.Response(status_code, json={"detail": "permanent"})

            with (
                self.subTest(status=status),
                patch("clientcaptain.sdk.time.sleep") as mock_sleep,
                install_mock_client(handler),
            ):
                with self.assertRaises(expected_exc) as ctx:
                    ClientCaptain(max_retries=3, backoff_factor=0.5).screen(ip="127.0.0.1")

            self.assertEqual(ctx.exception.status_code, status)
            self.assertEqual(attempts, 1)
            mock_sleep.assert_not_called()

    def test_async_retries_with_asyncio_sleep_and_does_not_block(self):
        attempts = 0

        def handler(request):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ConnectError("reset", request=request)
            if attempts == 2:
                return httpx.Response(503, json={"detail": "busy"})
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        async def run():
            with (
                patch("clientcaptain.sdk.time.sleep") as mock_sync_sleep,
                patch("clientcaptain.sdk.asyncio.sleep", new_callable=AsyncMock) as mock_async_sleep,
                install_mock_async_client(handler),
            ):
                result = await ClientCaptain(max_retries=3, backoff_factor=0.5).screen_async(
                    ip="127.0.0.1"
                )
                return result, mock_sync_sleep, mock_async_sleep

        result, mock_sync_sleep, mock_async_sleep = asyncio.run(run())
        self.assertEqual(result, {"verdict": "ALLOW", "signals": []})
        self.assertEqual(attempts, 3)
        mock_sync_sleep.assert_not_called()
        self.assertEqual(
            [call.args[0] for call in mock_async_sleep.await_args_list],
            [0.5, 1.0],
        )

    def test_async_exhausts_retries_and_fails_immediately_on_400(self):
        timeout_attempts = 0

        def timeout_handler(request):
            nonlocal timeout_attempts
            timeout_attempts += 1
            raise httpx.ReadTimeout("slow", request=request)

        async def run_timeout():
            with (
                patch("clientcaptain.sdk.asyncio.sleep", new_callable=AsyncMock) as mock_async_sleep,
                install_mock_async_client(timeout_handler),
            ):
                try:
                    await ClientCaptain(max_retries=2, backoff_factor=0.5).screen_async(ip="127.0.0.1")
                except ClientCaptainTimeoutError:
                    return mock_async_sleep
                self.fail("Expected ClientCaptainTimeoutError")

        mock_async_sleep = asyncio.run(run_timeout())
        self.assertEqual(timeout_attempts, 3)
        self.assertEqual(
            [call.args[0] for call in mock_async_sleep.await_args_list],
            [0.5, 1.0],
        )

        bad_request_attempts = 0

        def bad_request_handler(request):
            nonlocal bad_request_attempts
            bad_request_attempts += 1
            return httpx.Response(400, json={"detail": "bad request"})

        async def run_bad_request():
            with (
                patch("clientcaptain.sdk.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
                install_mock_async_client(bad_request_handler),
            ):
                try:
                    await ClientCaptain(max_retries=3, backoff_factor=0.5).screen_async(ip="127.0.0.1")
                except ClientCaptainAPIError as exc:
                    return exc, mock_sleep
                self.fail("Expected ClientCaptainAPIError")

        exc, mock_sleep = asyncio.run(run_bad_request())
        self.assertEqual(exc.status_code, 400)
        self.assertEqual(bad_request_attempts, 1)
        mock_sleep.assert_not_awaited()

if __name__ == "__main__":
    unittest.main()
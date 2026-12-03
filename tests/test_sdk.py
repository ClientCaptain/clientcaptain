import asyncio
import unittest
from importlib.metadata import PackageNotFoundError
from unittest.mock import patch

import httpx

from clientcaptain import ClientCaptain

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

        with patch("clientcaptain.sdk.version", return_value="1.0.0"):
            client = ClientCaptain(base_url="https://local.test/", timeout=3.0)
        with install_mock_client(handler):
            result = client.screen(domain=" Example.COM. ")

        self.assertEqual(result, response_data)
        self.assertEqual(str(requests[0].url), "https://local.test/v1/screen")
        self.assertEqual(
            requests[0].read(),
            b'{"email":null,"domain":"example.com","ip":null}',
        )
        self.assertEqual(requests[0].headers["user-agent"], "clientcaptain-python/1.0.0")
        self.assertNotIn("authorization", requests[0].headers)

    def test_user_agent_falls_back_when_package_metadata_is_missing(self):
        with patch(
            "clientcaptain.sdk.version",
            side_effect=PackageNotFoundError,
        ):
            client = ClientCaptain()

        self.assertEqual(
            client.headers["user-agent"],
            "clientcaptain-python/dev",
        )

    def test_custom_user_agent_is_respected_case_insensitively(self):
        requests = []

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={"verdict": "ALLOW", "signals": []})

        client = ClientCaptain(headers={"user-agent": "my-service/2.4"})
        with install_mock_client(handler):
            client.screen(ip="127.0.0.1")

        self.assertEqual(requests[0].headers["User-Agent"], "my-service/2.4")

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

    def test_screen_propagates_http_status_errors(self):
        with install_mock_client(
            lambda request: httpx.Response(503, json={"detail": "offline"})
        ):
            with self.assertRaises(httpx.HTTPStatusError):
                ClientCaptain().screen(ip="127.0.0.1")

    def test_screen_async_posts_payload_and_returns_response(self):
        requests = []
        response_data = {"verdict": "FLAG", "signals": []}

        def handler(request):
            requests.append(request)
            return httpx.Response(200, json=response_data)

        async def run():
            with patch("clientcaptain.sdk.version", return_value="1.0.0"):
                client = ClientCaptain()
            with install_mock_async_client(handler):
                return await client.screen_async(email="user@example.com")

        result = asyncio.run(run())
        self.assertEqual(result, response_data)
        self.assertEqual(
            requests[0].read(),
            b'{"email":"user@example.com","domain":null,"ip":null}',
        )
        self.assertEqual(requests[0].headers["user-agent"], "clientcaptain-python/1.0.0")

    def test_screen_async_rejects_empty_payload(self):
        async def run():
            return await ClientCaptain().screen_async()

        with self.assertRaisesRegex(ValueError, "At least one"):
            asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
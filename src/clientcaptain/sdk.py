from collections.abc import Mapping
from importlib.metadata import PackageNotFoundError, version

import httpx

VALID_VERDICTS = {"ALLOW", "FLAG", "BLOCK"}


class ClientCaptain:
    def __init__(
        self,
        base_url: str = "https://www.api.clientcaptain.io",
        api_key: str | None = None,
        timeout: float = 5.0,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        try:
            package_version = version("clientcaptain")
        except PackageNotFoundError:
            package_version = "dev"
        self.headers = httpx.Headers(
            {"User-Agent": f"clientcaptain-python/{package_version}"}
        )
        self.headers.update(headers or {})
        if api_key and api_key.strip():
            self.headers["Authorization"] = f"Bearer {api_key.strip()}"

    @staticmethod
    def _build_payload(
        email: str | None,
        domain: str | None,
        ip: str | None,
    ) -> dict[str, str | None]:
        payload = {
            "email": email.strip() if email else None,
            "domain": domain.strip().lower().rstrip(".") if domain else None,
            "ip": ip.strip() if ip else None,
        }
        if not any(payload.values()):
            raise ValueError("At least one of email, domain, or ip must be provided")
        return payload

    @staticmethod
    def _parse_response(response: httpx.Response) -> dict:
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict) or data.get("verdict") not in VALID_VERDICTS:
            raise ValueError("Invalid response payload from ClientCaptain API")
        return data

    def screen(
        self,
        *,
        email: str | None = None,
        domain: str | None = None,
        ip: str | None = None,
    ) -> dict:
        payload = self._build_payload(email, domain, ip)
        with httpx.Client(timeout=self.timeout, follow_redirects=True, headers=self.headers) as client:
            response = client.post(f"{self.base_url}/v1/screen", json=payload)
            return self._parse_response(response)

    async def screen_async(
        self,
        *,
        email: str | None = None,
        domain: str | None = None,
        ip: str | None = None,
    ) -> dict:
        payload = self._build_payload(email, domain, ip)
        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True, headers=self.headers) as client:
            response = await client.post(f"{self.base_url}/v1/screen", json=payload)
            return self._parse_response(response)
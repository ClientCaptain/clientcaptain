import importlib.metadata
from collections.abc import Mapping

import httpx

from clientcaptain.validation import validate_domain, validate_email, validate_ip

VALID_VERDICTS = {"ALLOW", "FLAG", "BLOCK"}


def _default_user_agent() -> str:
    try:
        version = importlib.metadata.version("clientcaptain")
    except importlib.metadata.PackageNotFoundError:
        version = "dev"
    return f"clientcaptain-python/{version}"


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
        self.headers = dict(headers or {})
        if not any(name.lower() == "user-agent" for name in self.headers):
            self.headers["User-Agent"] = _default_user_agent()
        if api_key and api_key.strip():
            self.headers["Authorization"] = f"Bearer {api_key.strip()}"

    @staticmethod
    def _build_payload(
        email: str | None,
        domain: str | None,
        ip: str | None,
    ) -> dict[str, str | None]:
        raw_email = email.strip() if email is not None else ""
        raw_domain = domain.strip() if domain is not None else ""
        raw_ip = ip.strip() if ip is not None else ""
        payload: dict[str, str | None] = {
            "email": validate_email(raw_email) if raw_email else None,
            "domain": validate_domain(raw_domain) if raw_domain else None,
            "ip": validate_ip(raw_ip) if raw_ip else None,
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
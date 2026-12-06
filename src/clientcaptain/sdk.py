import importlib.metadata
from collections.abc import Mapping

import httpx

from clientcaptain.validation import validate_domain, validate_email, validate_ip

from .exceptions import (
    ClientCaptainAPIError,
    ClientCaptainAuthError,
    ClientCaptainRateLimitError,
    ClientCaptainTimeoutError,
)

VALID_VERDICTS = {"ALLOW", "FLAG", "BLOCK"}


def _extract_error_detail(response: httpx.Response) -> str | None:
    try:
        data = response.json()
    except ValueError:
        return None
    if isinstance(data, dict):
        detail = data.get("detail")
        if detail is not None:
            return str(detail)
    return None


def _parse_retry_after(header: str | None) -> float | None:
    if not header:
        return None
    try:
        return float(header.strip())
    except ValueError:
        return None


def raise_for_api_error(response: httpx.Response) -> None:
    """Translate non-2xx HTTP responses into typed ClientCaptainError subclasses."""
    if response.is_success:
        return
    status = response.status_code
    detail = _extract_error_detail(response)
    suffix = f": {detail}" if detail else ""
    if status in (401, 403):
        raise ClientCaptainAuthError(
            f"Authentication failed (HTTP {status}){suffix}",
            status_code=status,
            detail=detail,
        )
    if status == 429:
        retry_after = _parse_retry_after(response.headers.get("Retry-After"))
        raise ClientCaptainRateLimitError(
            f"Rate limit exceeded (HTTP 429){suffix}",
            status_code=status,
            retry_after=retry_after,
            detail=detail,
        )
    raise ClientCaptainAPIError(
        f"ClientCaptain API error (HTTP {status}){suffix}",
        status_code=status,
        detail=detail,
    )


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
        raise_for_api_error(response)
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
        try:
            with httpx.Client(
                timeout=self.timeout, follow_redirects=True, headers=self.headers
            ) as client:
                response = client.post(f"{self.base_url}/v1/screen", json=payload)
                return self._parse_response(response)
        except httpx.TimeoutException as exc:
            raise ClientCaptainTimeoutError(f"Request timed out: {exc}") from exc
        except httpx.RequestError as exc:
            raise ClientCaptainAPIError(f"Network error: {exc}") from exc

    async def screen_async(
        self,
        *,
        email: str | None = None,
        domain: str | None = None,
        ip: str | None = None,
    ) -> dict:
        payload = self._build_payload(email, domain, ip)
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, follow_redirects=True, headers=self.headers
            ) as client:
                response = await client.post(f"{self.base_url}/v1/screen", json=payload)
                return self._parse_response(response)
        except httpx.TimeoutException as exc:
            raise ClientCaptainTimeoutError(f"Request timed out: {exc}") from exc
        except httpx.RequestError as exc:
            raise ClientCaptainAPIError(f"Network error: {exc}") from exc
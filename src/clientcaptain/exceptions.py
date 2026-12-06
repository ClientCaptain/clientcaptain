class ClientCaptainError(Exception):
    """Base exception for ClientCaptain SDK errors."""


class ClientCaptainAuthError(ClientCaptainError):
    """Raised when authentication or authorization fails (HTTP 401 / 403)."""

    def __init__(self, message: str, *, status_code: int, detail: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.detail = detail


class ClientCaptainRateLimitError(ClientCaptainError):
    """Raised when the API rate limit is exceeded (HTTP 429)."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 429,
        retry_after: float | None = None,
        detail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after
        self.detail = detail


class ClientCaptainTimeoutError(ClientCaptainError):
    """Raised when a request to the ClientCaptain API times out."""


class ClientCaptainAPIError(ClientCaptainError):
    """Raised for unexpected non-2xx HTTP responses or network transport errors."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        detail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.detail = detail

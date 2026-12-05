"""ClientCaptain is open-source threat intelligence for deterministic email, domain, and IP screening."""

from .exceptions import (
    ClientCaptainAPIError,
    ClientCaptainAuthError,
    ClientCaptainError,
    ClientCaptainRateLimitError,
    ClientCaptainTimeoutError,
)
from .sdk import ClientCaptain

__all__ = [
    "ClientCaptain",
    "ClientCaptainError",
    "ClientCaptainAuthError",
    "ClientCaptainRateLimitError",
    "ClientCaptainTimeoutError",
    "ClientCaptainAPIError",
]
__version__ = "1.0.0"

import ipaddress
import re
from typing import Literal

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,}|xn--[a-z0-9-]{2,})$")
_EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$")


def validate_ip(value: str) -> str:
    """Validate and canonicalize an IPv4 or IPv6 address."""
    normalized = value.strip()
    if not normalized:
        raise ValueError("IP address cannot be empty")
    try:
        return str(ipaddress.ip_address(normalized))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {normalized!r}") from exc


def validate_domain(value: str) -> str:
    """Validate and normalize a DNS domain name."""
    raw = value.strip().lower()
    if not raw:
        raise ValueError("Domain cannot be empty")
    if any(ch.isspace() for ch in raw):
        raise ValueError(f"Invalid domain: {value.strip()!r}")
    if raw.endswith(".."):
        raise ValueError(f"Invalid domain: {value.strip()!r}")
    normalized = raw[:-1] if raw.endswith(".") else raw
    if not normalized or len(normalized) > 253 or normalized.startswith("."):
        raise ValueError(f"Invalid domain: {value.strip()!r}")
    labels = normalized.split(".")
    if len(labels) < 2:
        raise ValueError(f"Invalid domain: {value.strip()!r}")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Invalid domain: {value.strip()!r}")
    tld = labels[-1]
    if not _TLD_RE.match(tld) or tld.endswith("-"):
        raise ValueError(f"Invalid domain: {value.strip()!r}")
    return normalized


def validate_email(value: str) -> str:
    """Validate an email address with strict local and domain checks."""
    normalized = value.strip()
    if not normalized or any(ch.isspace() for ch in normalized):
        raise ValueError(f"Invalid email address: {normalized!r}")
    parts = normalized.split("@")
    if len(parts) != 2:
        raise ValueError(f"Invalid email address: {normalized!r}")
    local, domain = parts
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or not _EMAIL_LOCAL_RE.match(local)
    ):
        raise ValueError(f"Invalid email address: {normalized!r}")
    try:
        normalized_domain = validate_domain(domain)
    except ValueError as exc:
        raise ValueError(f"Invalid email address: {normalized!r}") from exc
    return f"{local}@{normalized_domain}"


def validate_target(value: str) -> tuple[Literal["email", "domain", "ip"], str]:
    """Classify and validate a single CLI screening target."""
    normalized = value.strip()
    if not normalized:
        raise ValueError("Target cannot be empty.")
    try:
        return "ip", validate_ip(normalized)
    except ValueError:
        pass
    if "@" in normalized:
        return "email", validate_email(normalized)
    return "domain", validate_domain(normalized)

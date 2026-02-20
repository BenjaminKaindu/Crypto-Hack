"""Validation: authorization gate and SSRF prevention."""

import ipaddress
import re
from urllib.parse import urlparse

from src.config import BLOCKED_CIDRS, BLOCKED_HOSTNAMES


class ValidationError(Exception):
    """Raised when validation fails."""

    def __init__(self, message: str):
        self.message = message
        super().__init__(message)


def require_permission(permission_confirmed: bool) -> None:
    """Enforce that the user has explicitly confirmed authorization.

    Args:
        permission_confirmed: Must be True to proceed.

    Raises:
        ValidationError: If permission not confirmed.
    """
    if not permission_confirmed:
        raise ValidationError(
            "Scan refused: User must explicitly confirm authorization to scan the target. "
            "This is required for compliance and ethical use."
        )


def is_internal_ip(host: str) -> bool:
    """Check if host resolves to a blocked internal IP range."""
    if not host or host.strip() == "":
        return True
    host = host.strip().lower()
    # Remove port if present
    if ":" in host and not host.startswith("["):
        host = host.split(":")[0]
    try:
        ip = ipaddress.ip_address(host)
        for cidr_str in BLOCKED_CIDRS:
            network = ipaddress.ip_network(cidr_str, strict=False)
            if ip in network:
                return True
        return False
    except ValueError:
        # Not an IP - could be hostname
        return False


def is_blocked_hostname(host: str) -> bool:
    """Check if hostname is in blocked list."""
    if not host:
        return True
    host_lower = host.strip().lower()
    if host_lower in BLOCKED_HOSTNAMES:
        return True
    for blocked in BLOCKED_HOSTNAMES:
        if blocked.startswith(".") and host_lower.endswith(blocked):
            return True
    return False


# Hostname validation: letters, digits, hyphens, dots
HOST_RE = re.compile(r"^[a-z0-9.-]{1,253}$")


def extract_host_from_url(url: str) -> str:
    """Extract host from URL (domain or IP)."""
    if not url or not url.strip():
        return ""
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower() or ""
    except Exception:
        return ""


def validate_target_url(url: str) -> None:
    """Validate that target URL is not internal/private (SSRF prevention).

    Args:
        url: The target URL to validate.

    Raises:
        ValidationError: If target is internal or invalid.
    """
    host = extract_host_from_url(url)
    if not host:
        raise ValidationError("Invalid or empty target URL.")

    # Block internal hostnames
    if is_blocked_hostname(host):
        raise ValidationError(
            f"Scan refused: Target '{host}' is a local/internal hostname. "
            "Scanning internal addresses is not permitted to prevent SSRF and misuse."
        )

    # Block internal IPs
    if is_internal_ip(host):
        raise ValidationError(
            f"Scan refused: Target resolves to an internal/private IP range. "
            "Scanning internal addresses is not permitted."
        )

    # Basic hostname format
    if not HOST_RE.match(host.replace(":", "").split("%")[0]):
        raise ValidationError("Invalid hostname format in target URL.")


def validate_wallet_address(address: str | None) -> bool:
    """Basic validation for EVM-style wallet address (0x + 40 hex chars)."""
    if not address or not address.strip():
        return True  # Optional field
    addr = address.strip()
    if len(addr) != 42 or not addr.startswith("0x"):
        return False
    return all(c in "0123456789abcdefABCDEF" for c in addr[2:])

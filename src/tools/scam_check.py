"""Scam intelligence matching - read-only lookup against known datasets."""

import json
from pathlib import Path

from src.config import PROJECT_ROOT

# Default dataset paths (user can add more)
SCAM_DOMAINS_PATH = PROJECT_ROOT / "data" / "scam_domains.json"
SCAM_WALLETS_PATH = PROJECT_ROOT / "data" / "scam_wallets.json"


def _load_json_list(path: Path) -> set[str]:
    """Load a JSON list or set from file. Returns empty set if missing."""
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {str(x).strip().lower() for x in data if x}
        if isinstance(data, dict):
            return {str(k).strip().lower() for k in data.keys()}
        return set()
    except Exception:
        return set()


def scam_check(
    wallet_address: str | None = None,
    domain: str | None = None,
    target_url: str | None = None,
) -> dict:
    """Check wallet and/or domain against known scam datasets.

    Read-only. Does not interact with blockchain.

    Args:
        wallet_address: Optional EVM-style wallet address
        domain: Optional domain (e.g. from URL)
        target_url: Optional URL - domain will be extracted

    Returns:
        Dict with wallet_matched, domain_matched, sources, flags.
    """
    from urllib.parse import urlparse

    result = {
        "wallet_matched": False,
        "domain_matched": False,
        "wallet_sources": [],
        "domain_sources": [],
        "flags": [],
    }

    # Extract domain from URL if given
    if target_url and not domain:
        try:
            parsed = urlparse(
                target_url if target_url.startswith(("http://", "https://")) else "https://" + target_url
            )
            domain = (parsed.hostname or "").lower()
        except Exception:
            pass

    # Normalize
    wallet_norm = wallet_address.strip().lower() if wallet_address else None
    domain_norm = domain.strip().lower().split(":")[0] if domain else None

    # Load datasets
    scam_wallets = _load_json_list(SCAM_WALLETS_PATH)
    scam_domains = _load_json_list(SCAM_DOMAINS_PATH)

    # Check wallet
    if wallet_norm and wallet_norm in scam_wallets:
        result["wallet_matched"] = True
        result["wallet_sources"] = ["scam_wallets.json"]
        result["flags"].append("wallet_in_scam_dataset")

    # Check domain (exact and base domain)
    if domain_norm:
        if domain_norm in scam_domains:
            result["domain_matched"] = True
            result["domain_sources"] = ["scam_domains.json"]
            result["flags"].append("domain_in_scam_dataset")
        else:
            # Check base domain (e.g. sub.example.com -> example.com)
            parts = domain_norm.split(".")
            if len(parts) >= 2:
                base = ".".join(parts[-2:])
                if base in scam_domains:
                    result["domain_matched"] = True
                    result["domain_sources"] = ["scam_domains.json (base domain)"]
                    result["flags"].append("base_domain_in_scam_dataset")

    return result

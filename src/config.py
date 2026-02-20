"""Configuration for the crypto security assessment backend."""

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


# Blocked IP ranges for SSRF prevention
BLOCKED_CIDRS = [
    "127.0.0.0/8",      # Loopback
    "10.0.0.0/8",        # Private
    "172.16.0.0/12",     # Private
    "192.168.0.0/16",    # Private
    "169.254.0.0/16",    # Link-local
    "::1/128",           # IPv6 loopback
    "fc00::/7",         # IPv6 private
]
BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", ".local"}


def get_env(key: str, default: str | None = None) -> str | None:
    """Get environment variable."""
    return os.environ.get(key, default)


# Google Gemini API (via GEMINI_API_KEY) - set in .env
GEMINI_API_KEY = get_env("GEMINI_API_KEY")
# Default model: Gemini 1.5 Flash (most reliable on free tier)
MODEL = get_env("CRYPTO_SECURITY_MODEL", "gemini/gemini-2.5-flash")
RATE_LIMIT_PER_HOUR = int(get_env("RATE_LIMIT_PER_HOUR", "10") or "10")

# RAG embedding: Ollama embeddinggemma:300m (local) is default. Fallback: sentence-transformers
OLLAMA_BASE_URL = get_env("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_EMBEDDING_MODEL = get_env("OLLAMA_EMBEDDING_MODEL", "embeddinggemma:300m")
RAG_EMBEDDING_MODEL = get_env("RAG_EMBEDDING_MODEL", "ollama/embeddinggemma:300m")
# Optional: HF_TOKEN suppresses "unauthenticated requests" warning from Hugging Face Hub
HF_TOKEN = get_env("HF_TOKEN") or get_env("HUGGING_FACE_HUB_TOKEN")

# Paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
KNOWLEDGE_SOURCES = PROJECT_ROOT / "knowledge" / "sources"
KNOWLEDGE_EMBEDDINGS = PROJECT_ROOT / "knowledge" / "embeddings"
LOOT_DIR = PROJECT_ROOT / "loot"

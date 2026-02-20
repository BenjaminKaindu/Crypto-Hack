#!/usr/bin/env python3
"""Run a single assessment via CLI (avoids uvicorn RAG stability issues).

Usage:
    python scripts/run_assessment.py https://example.com
    python scripts/run_assessment.py https://example.com --wallet 0x1234...
"""
import argparse
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.agent import run_assessment


def main():
    parser = argparse.ArgumentParser(description="Run crypto security assessment")
    parser.add_argument("target_url", help="URL to assess (e.g. https://example.com)")
    parser.add_argument("--wallet", default=None, help="Optional wallet address to check")
    parser.add_argument("--json", action="store_true", help="Output full JSON")
    args = parser.parse_args()

    async def _run():
        return await run_assessment(
            target_url=args.target_url,
            wallet_address=args.wallet,
            permission_confirmed=True,
        )

    result = asyncio.run(_run())
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print(f"Security: {result['security_posture_score']}/10")
        print(f"Scam exposure: {result['scam_exposure_score']}/10")
        print(f"Nuclei findings: {len(result['nuclei_findings'])}")
        print("\nExplanation:\n", result["explanation"])

    return 0


if __name__ == "__main__":
    sys.exit(main())

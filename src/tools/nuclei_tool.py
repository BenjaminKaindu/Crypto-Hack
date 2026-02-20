"""Nuclei wrapper - detection-only, safe templates only."""

import asyncio
import json
import shutil
from pathlib import Path

# Safe tags for detection-only: misconfig, exposure, config, CVE, security-headers, tech-detect
# Excluded: fuzz, dos, and any exploitation templates
SAFE_TAGS = [
    "misconfig",
    "exposure",
    "config",
    "cve",
    "security-headers",
    "tech-detect",
]
EXCLUDE_TAGS = ["fuzz", "dos", "rce", "sqli", "xss", "lfi", "ssrf", "exploit"]


async def nuclei_scan(
    target_url: str,
    timeout: int = 300,
) -> dict:
    """Run Nuclei with detection-only safe templates.

    Args:
        target_url: Target URL (e.g. https://example.com)
        timeout: Max seconds for scan

    Returns:
        Dict with findings, raw_output, exit_code, error.
    """
    nuclei_path = shutil.which("nuclei")
    if not nuclei_path:
        return {
            "findings": [],
            "raw_output": "",
            "exit_code": -1,
            "error": "nuclei not found. Install with: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        }

    tags_arg = ",".join(SAFE_TAGS)
    etags_arg = ",".join(EXCLUDE_TAGS)

    cmd = [
        nuclei_path,
        "-u", target_url,
        "-tags", tags_arg,
        "-etags", etags_arg,
        "-jsonl",
        "-silent",
        "-no-color",
        "-rate-limit", "50",
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.DEVNULL,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        return {
            "findings": [],
            "raw_output": "",
            "exit_code": -1,
            "error": f"Scan timed out after {timeout} seconds",
        }

    raw_out = (stdout + stderr).decode(errors="replace")

    findings = []
    for line in raw_out.strip().split("\n"):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            findings.append({
                "template_id": obj.get("template-id", ""),
                "template": obj.get("template", ""),
                "name": obj.get("info", {}).get("name", ""),
                "severity": obj.get("info", {}).get("severity", "unknown"),
                "matched_at": obj.get("matched-at", obj.get("host", "")),
            })
        except json.JSONDecodeError:
            continue

    return {
        "findings": findings,
        "raw_output": raw_out[:8000] if raw_out else "",
        "exit_code": proc.returncode or 0,
        "error": None,
    }

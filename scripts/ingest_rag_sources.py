#!/usr/bin/env python3
"""
Ingest RAG knowledge from crypto hack sources and vulnerability payloads.

Sources:
- SlowMist Hacked (https://hacked.slowmist.io/) - blockchain hack database
- Forta labelled-datasets - Web3 threat datasets (malicious contracts, phishing)
- Crypto Hall of Shame - curated crypto scams/hacks
- PayloadsAllTheThings - web app security payloads and techniques

Run: python scripts/ingest_rag_sources.py
"""

import csv
import io
import re
import sys
from pathlib import Path

# Add project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
SOURCES_DIR = PROJECT_ROOT / "knowledge" / "sources"


def ensure_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    return p


def _get(url: str) -> str | None:
    """Fetch URL, return text or None."""
    try:
        import httpx
        r = httpx.get(url, follow_redirects=True, timeout=60)
        r.raise_for_status()
        return r.text
    except Exception as e:
        print(f"  Fetch error {url[:60]}...: {e}")
        return None


def fetch_slowmist() -> None:
    """Fetch hack entries from SlowMist Hacked."""
    out_dir = ensure_dir(SOURCES_DIR / "slowmist")
    html = _get("https://hacked.slowmist.io/")
    if not html:
        return
    entries = []
    try:
        # HTML structure: Hacked target: </em>NAME</h3> ... Description ... Amount ... Attack method
        blocks = re.split(r"Hacked target:\s*</em>", html)
        for block in blocks[1:51]:
            m = re.match(r"([^<]+)</h3>", block)
            target = m.group(1).strip() if m else ""
            desc = ""
            if "Description of the event:" in block:
                m2 = re.search(r"Description of the event:\s*</em>([^<]+)", block)
                if m2:
                    desc = m2.group(1).strip()[:500]
            amount = ""
            if "Amount of loss:" in block:
                m3 = re.search(r"Amount of loss:.*?\$\s*([\d,.-]+)", block, re.DOTALL)
                if m3:
                    amount = m3.group(1).strip()
            method = ""
            if "Attack method:" in block:
                m4 = re.search(r"Attack method:\s*</em>([^<]+)", block)
                if m4:
                    method = m4.group(1).strip()
            if target or desc:
                entries.append(f"Target: {target}\nDescription: {desc}\nAmount: ${amount}\nAttack method: {method}")
    except Exception as e:
        print(f"SlowMist parse error: {e}")
    content = "\n\n---\n\n".join(entries)
    (out_dir / "hacked_events.md").write_text(f"# SlowMist Hacked - Blockchain Security Incidents\n\n{content}", encoding="utf-8")
    print(f"SlowMist: saved {len(entries)} entries to slowmist/hacked_events.md")


def fetch_forta() -> None:
    """Fetch and process Forta labelled-datasets via raw GitHub."""
    out_dir = ensure_dir(SOURCES_DIR / "forta")
    urls = [
        "https://raw.githubusercontent.com/forta-network/labelled-datasets/main/labels/1/malicious_smart_contracts.csv",
        "https://raw.githubusercontent.com/forta-network/labelled-datasets/main/labels/1/phishing_scams.csv",
        "https://raw.githubusercontent.com/forta-network/labelled-datasets/main/labels/1/etherscan_malicious_labels.csv",
        "https://raw.githubusercontent.com/forta-network/labelled-datasets/main/labels/10/malicious_smart_contracts.csv",
    ]
    parts = []
    for url in urls:
        txt = _get(url)
        if not txt:
            continue
        try:
            reader = csv.DictReader(io.StringIO(txt))
            rows = list(reader)
            if not rows:
                continue
            cols = list(rows[0].keys())
            name = url.split("/")[-1].replace(".csv", "")
            summary = f"# Forta {name}\n\nDataset: {len(rows)} records. Columns: {', '.join(cols)}\n\n"
            for i, row in enumerate(rows[:15]):
                summary += f"- " + " | ".join(f"{k}={str(v)[:60]}" for k, v in row.items() if v) + "\n"
            if len(rows) > 15:
                summary += f"\n... and {len(rows)-15} more. Web3 threat labels: exploit, heist, phish-hack.\n"
            parts.append(summary)
        except Exception as e:
            print(f"  Forta parse {url}: {e}")
    if parts:
        (out_dir / "labelled_datasets.md").write_text("\n\n".join(parts), encoding="utf-8")
        print(f"Forta: saved to forta/labelled_datasets.md")


def fetch_crypto_hall_of_shame() -> None:
    """Fetch crypto-hall-of-shame from GitHub raw."""
    out_dir = ensure_dir(SOURCES_DIR / "crypto_hall_of_shame")
    url = "https://raw.githubusercontent.com/nurkiewicz/crypto-hall-of-shame/master/README.adoc"
    text = _get(url)
    if not text:
        return
    # Simplify asciidoc links: url[title] -> title
    text = re.sub(r"https?://[^\s\[\]]+\[([^\]]+)\]", r"\1", text)
    text = re.sub(r"\|===", "\n", text)
    (out_dir / "crypto_hall_of_shame.md").write_text(
        "# Crypto Hall of Shame - Scams, Hacks and Fails\n\n" + text, encoding="utf-8"
    )
    print("Crypto Hall of Shame: saved to crypto_hall_of_shame/crypto_hall_of_shame.md")


def fetch_payloads_all_the_things() -> None:
    """Fetch selected PayloadsAllTheThings READMEs via GitHub raw."""
    out_dir = ensure_dir(SOURCES_DIR / "payloads")
    base = "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master"
    # Paths for relevant categories (spaces -> %20 in URL)
    paths = [
        "CORS Misconfiguration/README.md",
        "Server Side Request Forgery/README.md",
        "SQL Injection/README.md",
        "Business Logic Errors/README.md",
        "API Key Leaks/README.md",
        "Directory Traversal/README.md",
        "File Inclusion/README.md",
        "Open Redirect/README.md",
        "Reverse Proxy Misconfigurations/README.md",
        "OAuth Misconfiguration/README.md",
        "JSON Web Token/README.md",
    ]
    count = 0
    for path in paths:
        url = f"{base}/{path.replace(' ', '%20')}"
        content = _get(url)
        if content:
            name = path.split("/")[0].replace(" ", "_") + ".md"
            (out_dir / name).write_text(content[:40000], encoding="utf-8")
            count += 1
    print(f"PayloadsAllTheThings: saved {count} vulnerability docs to payloads/")


def main():
    print("Ingesting RAG sources...\n")
    fetch_slowmist()
    fetch_forta()
    fetch_crypto_hall_of_shame()
    fetch_payloads_all_the_things()
    print("\nDone. Run: python scripts/index_rag.py  (or POST /knowledge/index)")


if __name__ == "__main__":
    main()

# Crypto Security Assessment Backend

Defensive security assessment for crypto platforms, dApps, and API endpoints. **Detection-only** — no exploitation.

## Quick start

See **[START.md](START.md)** for full start and test commands.

**Start the API server:**
```bash
cd crypto-security-backend
source venv/bin/activate
uvicorn src.main:app --reload --port 8000
```

Then open **http://localhost:8000** (redirects to docs) or **http://localhost:8000/docs**

## Features

- **Scam intelligence**: Match wallet/domain against known scam datasets (read-only)
- **Surface scan**: Nuclei with safe templates (misconfig, CVE, headers, exposure)
- **RAG**: Match findings with past crypto exploitations (add docs to `knowledge/sources/`)
- **Scores**: Security Posture (0–10) and Scam Exposure (0–10)
- **AI explanation**: Gemini translates findings into plain language

## Setup

```bash
cd crypto-security-backend
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with GEMINI_API_KEY
```

## Nuclei (required for scanning)

```bash
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates
```


## API

### POST /assess

```json
{
  "target_url": "https://example.com",
  "wallet_address": "0x...",
  "permission_confirmed": true
}
```

**Required**: `permission_confirmed` must be `true` — scan is refused otherwise.

### Response

- `security_posture_score`: 0–10 (higher = lower risk)
- `scam_exposure_score`: 0–10 (higher = lower risk)
- `nuclei_findings`: Detection results
- `scam_check`: Wallet/domain match status
- `explanation`: Plain-language summary

## RAG: Knowledge Sources

Pre-configured sources (run `python scripts/ingest_rag_sources.py` to fetch):

| Source | Description |
|--------|-------------|
| [SlowMist Hacked](https://hacked.slowmist.io/) | Blockchain hack database |
| [Forta labelled-datasets](https://github.com/forta-network/labelled-datasets) | Malicious contracts, phishing addresses |
| [Crypto Hall of Shame](https://github.com/nurkiewicz/crypto-hall-of-shame) | Curated crypto scams/hacks |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | Web app vulnerability techniques |

After ingesting (or adding custom docs to `knowledge/sources/`):

```bash
python scripts/index_rag.py
# or
curl -X POST http://localhost:8000/knowledge/index
```

Requires: `pip install sentence-transformers faiss-cpu`. EmbeddingGemma may need [license acceptance](https://huggingface.co/google/embeddinggemma-300m).

## Safeguards

- Blocks internal IPs and localhost (SSRF prevention)
- Requires explicit permission confirmation
- Rate limiting (configurable)
- Nuclei restricted to safe tags only (no fuzz, dos, exploitation)

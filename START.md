# Start the Crypto Security Agent

## 1. Start the server

```bash
cd "/Users/macbook/Hackarizona Hackday Training/crypto-security-backend"
source venv/bin/activate
uvicorn src.main:app --reload --port 8000
```

When running, you should see:
```
INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
INFO:     Started reloader process ...
INFO:     Application startup complete.
```

## 2. Test it

**In browser:**
- Open **http://localhost:8000** → redirects to API docs
- Or go directly to **http://localhost:8000/docs**

**Health check:**
```bash
curl http://localhost:8000/health
```
Expected: `{"status":"ok","service":"crypto-security-backend"}`

**Run an assessment:**
```bash
curl -X POST http://localhost:8000/assess \
  -H "Content-Type: application/json" \
  -d '{"target_url": "https://example.com", "permission_confirmed": true}'
```

*Note: Assessment takes 1–3 minutes (Nuclei scan + RAG + Gemini).*

## 3. Streamlit UI (recommended)

```bash
cd "/Users/macbook/Hackarizona Hackday Training/crypto-security-backend"
source venv/bin/activate
pip install streamlit
streamlit run streamlit_app.py
```

Opens a web UI at http://localhost:8501. Use sidebar to set API URL (localhost:8000 or your ngrok URL).

## 4. Expose with ngrok (for remote access)

In a **separate terminal** (with the server already running):
```bash
ngrok http 8000
```

ngrok will display the public URL, e.g. `https://abc123.ngrok-free.app`. Share this URL so others can reach the API. Paste it in the Streamlit sidebar "API Base URL" when using the UI remotely.

## 5. Optional: CLI instead of API

```bash
cd "/Users/macbook/Hackarizona Hackday Training/crypto-security-backend"
source venv/bin/activate
python scripts/run_assessment.py https://example.com
```

## Prerequisites

- **GEMINI_API_KEY** in `.env` – get a key at https://aistudio.google.com/apikey  
  If you see "API Key not found" or BadRequestError, your key may be invalid – **create a new key** and update `.env`.
- **Nuclei** (optional, for scanning): `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` then `nuclei -update-templates`
- **sentence-transformers + faiss-cpu** (for RAG): in requirements.txt  
- **EmbeddingGemma** (default RAG model): If gated, add `HF_TOKEN` to `.env` or set `RAG_EMBEDDING_MODEL=all-MiniLM-L6-v2` to use the fallback.

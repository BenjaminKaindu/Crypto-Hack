# Crypto Security API – Frontend Integration Guide

The API is exposed via **ngrok** and can be used from any computer on the internet.

---

## Base URL

Ask the person running the backend for the current ngrok URL. It looks like:

```
https://abc123.ngrok-free.app
```

**Note:** On the free tier, this URL changes each time ngrok restarts. Get a new URL when that happens.

---

## Endpoints

### 1. Health check

```
GET {BASE_URL}/health
```

**Response:**
```json
{"status": "ok", "service": "crypto-security-backend"}
```

Use this to check that the API is reachable before calling `/assess`.

---

### 2. Run a security assessment (main action)

```
POST {BASE_URL}/assess
Content-Type: application/json
```

**Request body:**
```json
{
  "target_url": "https://example.com",
  "wallet_address": "0x1234...",   // optional – omit if not needed
  "permission_confirmed": true       // must be true
}
```

**Response:**
```json
{
  "security_posture_score": 7.5,
  "scam_exposure_score": 10.0,
  "nuclei_findings": [
    {
      "template_id": "CVE-2024-xxxx",
      "name": "Example vulnerability",
      "severity": "high",
      "matched_at": "https://example.com/path"
    }
  ],
  "scam_check": {
    "wallet_matched": false,
    "domain_matched": false,
    "flags": []
  },
  "explanation": "Plain-language summary from Gemini...",
  "recommended_actions": ["Action 1", "Action 2", ...]
}
```

---

## Frontend usage

### JavaScript / fetch

```javascript
const BASE_URL = "https://YOUR-NGROK-URL.ngrok-free.app";

// 1. Check API is up
const health = await fetch(`${BASE_URL}/health`);
const ok = (await health.json()).status === "ok";

// 2. Run assessment (takes 1–3 minutes)
const response = await fetch(`${BASE_URL}/assess`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    target_url: "https://demo.owasp-juice.shop",
    permission_confirmed: true
  })
});

const result = await response.json();
console.log(result.security_posture_score);  // 0–10
console.log(result.explanation);
```

### Axios

```javascript
const BASE_URL = "https://YOUR-NGROK-URL.ngrok-free.app";

const result = await axios.post(`${BASE_URL}/assess`, {
  target_url: "https://example.com",
  permission_confirmed: true
});

console.log(result.data.explanation);
```

---

## Notes for frontend developers

1. **Long requests:** An assessment can take 1–3 minutes. Use a loading state and avoid short timeouts.
2. **CORS:** The API sends CORS headers so browser requests from any origin are allowed.
3. **Rate limit:** 10 assessments per hour per IP.
4. **Error handling:** On `400`, check `response.detail` (e.g. invalid URL or missing `permission_confirmed`).
5. **API docs:** Open `{BASE_URL}/docs` in a browser to see the Swagger UI.

---

## Example UI flow

1. User enters a URL (and optionally a wallet address).
2. User must check a box like “I have permission to scan this target.”
3. Call `POST /assess` with those values.
4. Show a loading indicator for 1–3 minutes.
5. Display: security score, scam score, explanation, and recommended actions.

"""Streamlit UI for Crypto Security Assessment Agent."""

import streamlit as st
import httpx
import json
from urllib.parse import urlparse

st.set_page_config(
    page_title="Crypto Security Assessment",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom CSS for polish
st.markdown("""
<style>
    .stApp { background: linear-gradient(135deg, #0f172a 0%, #1e293b 50%, #0f172a 100%); }
    .main-header {
        font-size: 2.2rem;
        font-weight: 700;
        background: linear-gradient(90deg, #38bdf8, #818cf8);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 0.5rem;
    }
    .score-card {
        background: linear-gradient(145deg, #1e293b 0%, #334155 100%);
        border-radius: 12px;
        padding: 1.2rem;
        margin: 0.5rem 0;
        border: 1px solid #475569;
        box-shadow: 0 4px 6px -1px rgb(0 0 0 / 0.3);
    }
    .score-good { color: #4ade80; }
    .score-warn { color: #fbbf24; }
    .score-bad { color: #f87171; }
    .finding-card {
        background: #1e293b;
        border-radius: 8px;
        padding: 0.8rem;
        margin: 0.4rem 0;
        border-left: 4px solid #818cf8;
    }
    .explanation-box {
        background: #1e293b;
        border-radius: 12px;
        padding: 1.5rem;
        border: 1px solid #475569;
        white-space: pre-wrap;
    }
    div[data-testid="stSidebar"] { background: #0f172a; }
</style>
""", unsafe_allow_html=True)

# Sidebar
with st.sidebar:
    st.markdown("### ⚙️ Configuration")
    api_url = st.text_input(
        "API Base URL",
        value="http://localhost:8000",
        help="Use http://localhost:8000 for local, or paste your ngrok URL (e.g. https://xxx.ngrok-free.app)",
    ).rstrip("/")
    
    if st.button("🔍 Check API"):
        try:
            r = httpx.get(f"{api_url}/health", timeout=5)
            if r.status_code == 200:
                st.success("API is reachable")
            else:
                st.error(f"API returned {r.status_code}")
        except Exception as e:
            st.error(f"Cannot reach API: {e}")
    
    st.markdown("---")
    st.markdown("**About**")
    st.caption("Defensive security assessment for crypto platforms. Detection-only: scam checks, Nuclei scan, RAG knowledge search.")
    st.caption("Ensure the backend is running: `uvicorn src.main:app --host 0.0.0.0 --port 8000`")

# Main content
st.markdown('<p class="main-header">🛡️ Crypto Security Assessment</p>', unsafe_allow_html=True)
st.markdown("Assess the security posture of crypto websites, dApps, and API endpoints.")
st.markdown("---")

col1, col2 = st.columns([2, 1])

with col1:
    target_url = st.text_input(
        "Target URL",
        placeholder="https://example.com or https://demo.owasp-juice.shop",
        help="URL of the website, dApp, or API to assess",
    )
    
    wallet_address = st.text_input(
        "Wallet Address (optional)",
        placeholder="0x...",
        help="Optional: check against known scam datasets",
    )

with col2:
    permission_confirmed = st.checkbox(
        "I have permission to scan this target",
        value=False,
        help="Required: You must confirm authorization to scan",
    )

run_assessment = st.button("🚀 Run Assessment", type="primary", use_container_width=True)

if run_assessment:
    if not target_url or not target_url.strip():
        st.error("Please enter a target URL.")
    elif not permission_confirmed:
        st.error("You must confirm that you have permission to scan the target.")
    else:
        # Validate URL format
        try:
            parsed = urlparse(target_url)
            if not parsed.scheme or not parsed.netloc:
                raise ValueError("Invalid URL")
        except Exception:
            st.error("Please enter a valid URL (e.g. https://example.com)")
            st.stop()

        with st.spinner("Running assessment... This may take 1–3 minutes. Scam check, Nuclei scan, RAG search, and AI explanation in progress."):
            try:
                with httpx.Client(timeout=300) as client:
                    r = client.post(
                        f"{api_url}/assess",
                        json={
                            "target_url": target_url.strip(),
                            "wallet_address": wallet_address.strip() or None,
                            "permission_confirmed": True,
                        },
                    )
                    r.raise_for_status()
                    result = r.json()
            except httpx.ConnectError:
                st.error("Could not connect to the API. Ensure the backend is running and the API URL is correct.")
                st.info("Local: `uvicorn src.main:app --host 0.0.0.0 --port 8000` | With ngrok: paste your ngrok URL in the sidebar.")
                st.stop()
            except httpx.HTTPStatusError as e:
                st.error(f"API error {e.response.status_code}: {e.response.text[:300]}")
                st.stop()
            except Exception as e:
                st.error(f"Error: {e}")
                st.stop()

        st.success("Assessment complete!")
        st.markdown("---")

        # Scores
        sec_score = result.get("security_posture_score", 0)
        scam_score = result.get("scam_exposure_score", 0)

        sc1, sc2 = st.columns(2)
        with sc1:
            sec_color = "score-good" if sec_score >= 7 else ("score-warn" if sec_score >= 4 else "score-bad")
            st.markdown(f'<div class="score-card"><span class="{sec_color}"><b>Security Posture</b></span><br><span style="font-size:2rem">{sec_score}/10</span></div>', unsafe_allow_html=True)
        with sc2:
            scam_color = "score-good" if scam_score >= 7 else ("score-warn" if scam_score >= 4 else "score-bad")
            st.markdown(f'<div class="score-card"><span class="{scam_color}"><b>Scam Exposure</b></span><br><span style="font-size:2rem">{scam_score}/10</span></div>', unsafe_allow_html=True)

        st.markdown("---")

        # Explanation
        explanation = result.get("explanation", "")
        if explanation:
            st.markdown("### 📋 Summary")
            st.markdown(f'<div class="explanation-box">{explanation}</div>', unsafe_allow_html=True)

        # Recommended actions
        actions = result.get("recommended_actions") or []
        if actions:
            st.markdown("### ✅ Recommended Actions")
            for a in actions:
                st.markdown(f"- {a}")

        # Nuclei findings
        findings = result.get("nuclei_findings") or []
        if findings:
            st.markdown("### 🔎 Nuclei Findings")
            for f in findings[:15]:
                sev = (f.get("severity") or "info").lower()
                color = "#f87171" if sev in ("critical", "high") else "#fbbf24" if sev == "medium" else "#38bdf8"
                st.markdown(f'<div class="finding-card"><b>{f.get("name", "N/A")}</b> — <span style="color:{color}">{sev}</span><br><code>{f.get("template_id", "")}</code> — {f.get("matched_at", "")}</div>', unsafe_allow_html=True)
            if len(findings) > 15:
                st.caption(f"... and {len(findings) - 15} more findings")

        # Scam check
        scam = result.get("scam_check") or {}
        if scam.get("wallet_matched") or scam.get("domain_matched"):
            st.warning(f"⚠️ Scam flags: {scam.get('flags', [])}")

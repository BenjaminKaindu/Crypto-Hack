"""Defensive security assessment agent using Gemini."""

import asyncio
import json
import os
from typing import Optional

from src.config import GEMINI_API_KEY, MODEL
from src.agent.prompts import EXPLAINER_SYSTEM
from src.knowledge.rag import RAGEngine
from src.tools.nuclei_tool import nuclei_scan
from src.tools.scam_check import scam_check
from src.tools.notes import create_note


def _ensure_gemini_env():
    if GEMINI_API_KEY:
        os.environ.setdefault("GEMINI_API_KEY", GEMINI_API_KEY)


# Fallback models if primary fails (e.g. BadRequestError, rate limit)
GEMINI_FALLBACK_MODELS = [
    "gemini/gemini-2.5-flash",
    "gemini/gemma-3-12b-it",
    "gemini/gemma-3-4b-it",
]


async def _call_gemini(
    system: str,
    user_content: str,
    tools: Optional[list] = None,
) -> str:
    """Call Gemini. Prefer native SDK, fall back to LiteLLM."""
    _ensure_gemini_env()
    if not GEMINI_API_KEY:
        raise ValueError("GEMINI_API_KEY not set. Add it to .env")

    # Try native google-generativeai SDK first (reliable auth)
    try:
        return await _call_gemini_native(system, user_content)
    except Exception:
        pass

    # LiteLLM fallback (with explicit api_key)
    from litellm import acompletion
    combined = f"{system}\n\n---\n\n{user_content}" if system else user_content
    messages = [{"role": "user", "content": combined}]
    models_to_try = [MODEL] + [m for m in GEMINI_FALLBACK_MODELS if m != MODEL]
    last_error = None

    for model in models_to_try:
        try:
            resp = await acompletion(
                model=model,
                messages=messages,
                temperature=0.1,
                max_tokens=4096,
                api_key=GEMINI_API_KEY,
            )
            return (resp.choices[0].message.content or "").strip()
        except Exception as e:
            last_error = e
            err_str = str(e).lower()
            if "api_key" in err_str or "api key" in err_str or "invalid" in err_str:
                raise ValueError(
                    "Gemini API key invalid. Get a key at https://aistudio.google.com/apikey"
                ) from e
            continue
    raise last_error


async def _call_gemini_native(system: str, user_content: str) -> str:
    """Call Gemini/Gemma via google-generativeai SDK."""
    model_id = MODEL.split("/")[-1] if "/" in MODEL else MODEL
    is_gemma = "gemma" in model_id.lower()

    def _sync_gen():
        import google.generativeai as genai
        genai.configure(api_key=GEMINI_API_KEY)
        # Gemma does not support system_instruction; prepend to user content
        prompt = user_content
        if is_gemma and system:
            prompt = f"{system}\n\n---\n\n{user_content}"
        model = genai.GenerativeModel(
            model_id,
            system_instruction=system if not is_gemma else None,
        )
        resp = model.generate_content(
            prompt,
            generation_config={"temperature": 0.1, "max_output_tokens": 4096},
        )
        if resp.text:
            return resp.text.strip()
        raise ValueError("Empty response")

    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, _sync_gen)


async def run_assessment(
    target_url: str,
    wallet_address: Optional[str] = None,
    permission_confirmed: bool = False,
) -> dict:
    """Run the full defensive assessment.

    Args:
        target_url: Target URL (website, dApp, API)
        wallet_address: Optional wallet to check against scam datasets
        permission_confirmed: Must be True or scan is refused

    Returns:
        Dict with scores, findings, explanation, rag_matches, etc.
    """
    from src.validation import require_permission, validate_target_url, ValidationError

    require_permission(permission_confirmed)
    validate_target_url(target_url)

    result = {
        "security_posture_score": 10.0,
        "scam_exposure_score": 10.0,
        "nuclei_findings": [],
        "scam_check": {},
        "rag_matches": {},
        "explanation": "",
        "recommended_actions": [],
    }

    # 1. Scam intelligence
    scam = scam_check(wallet_address=wallet_address, target_url=target_url)
    result["scam_check"] = scam

    # Scam score: 10 if no match, lower if matched
    if scam.get("wallet_matched") or scam.get("domain_matched"):
        result["scam_exposure_score"] = 2.0  # High risk
    else:
        result["scam_exposure_score"] = 10.0  # No known scam association

    # 2. Nuclei scan
    nuclei_result = await nuclei_scan(target_url)
    findings = nuclei_result.get("findings", [])
    result["nuclei_findings"] = findings

    # Security posture score from Nuclei severity
    severity_penalties = {"critical": 3, "high": 2, "medium": 1, "low": 0.5, "info": 0.2}
    penalty = sum(severity_penalties.get(f.get("severity", "").lower(), 0) for f in findings)
    result["security_posture_score"] = max(0, min(10, 10 - penalty))

    # 3. RAG: match findings with past exploitations (run in executor - blocks event loop)
    def _do_rag():
        rag = RAGEngine()
        out = {}
        for f in findings[:10]:
            template_id = f.get("template_id", "")
            name = f.get("name", "")
            severity = f.get("severity", "")
            query = f"{template_id} {name} {severity} crypto blockchain"
            chunks = rag.search(query, top_k=3)
            if chunks:
                out[f"{template_id}:{name}"] = chunks
        return out

    loop = asyncio.get_event_loop()
    result["rag_matches"] = await loop.run_in_executor(None, _do_rag)

    # 4. Save notes
    create_note(
        key="assessment_summary",
        value=f"Assessment of {target_url}: {len(findings)} findings, scam={scam.get('flags', [])}",
        category="finding",
        target_url=target_url,
        security_score=result["security_posture_score"],
        scam_score=result["scam_exposure_score"],
    )

    # 5. Gemini explanation
    findings_summary = json.dumps([{
        "name": f.get("name"),
        "severity": f.get("severity"),
        "template": f.get("template_id"),
    } for f in findings], indent=2)

    rag_summary = ""
    for k, v in result["rag_matches"].items():
        rag_summary += f"\n**{k}**:\n" + "\n".join(f"- {c[:300]}..." if len(c) > 300 else f"- {c}" for c in v[:2])

    user_content = f"""Summarize this defensive security assessment for the user.

## Target
{target_url}

## Scam Check
- Wallet matched: {scam.get('wallet_matched', False)}
- Domain matched: {scam.get('domain_matched', False)}
- Flags: {scam.get('flags', [])}

## Nuclei Findings (detection-only, indicators not exploits)
{findings_summary}

## Similar Past Crypto Exploitations (from knowledge base)
{rag_summary if rag_summary else "No similar exploitations found in knowledge base."}

## Scores
- Security Posture: {result['security_posture_score']}/10 (higher = lower risk)
- Scam Exposure: {result['scam_exposure_score']}/10 (higher = lower risk)

Provide a clear, plain-language explanation. Do not exaggerate. Frame findings as indicators. List 3-5 recommended actions."""

    try:
        result["explanation"] = await _call_gemini(EXPLAINER_SYSTEM, user_content)
    except ValueError as e:
        result["explanation"] = (
            f"Assessment complete. Security: {result['security_posture_score']}/10, "
            f"Scam exposure: {result['scam_exposure_score']}/10. Findings: {len(findings)} Nuclei checks. "
            f"Gemini unavailable: {e}"
        )
    except Exception as e:
        err_msg = str(e).lower()
        if "api" in err_msg and ("key" in err_msg or "invalid" in err_msg):
            hint = "Get a valid key at https://aistudio.google.com/apikey and set GEMINI_API_KEY in .env"
        else:
            hint = type(e).__name__
        result["explanation"] = (
            f"Assessment complete. Security: {result['security_posture_score']}/10, "
            f"Scam exposure: {result['scam_exposure_score']}/10. Findings: {len(findings)} Nuclei checks. "
            f"(Gemini unavailable: {hint})"
        )

    return result


class DefensiveAgent:
    """Defensive security agent - orchestrates tools and Gemini."""

    def __init__(self, model: Optional[str] = None):
        self.model = model or MODEL
        self.rag = RAGEngine()

    async def assess(
        self,
        target_url: str,
        wallet_address: Optional[str] = None,
        permission_confirmed: bool = False,
    ) -> dict:
        """Run full assessment. Delegates to run_assessment."""
        return await run_assessment(
            target_url=target_url,
            wallet_address=wallet_address,
            permission_confirmed=permission_confirmed,
        )

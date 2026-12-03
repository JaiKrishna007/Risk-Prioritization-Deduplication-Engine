"""Developer Remediation Assistant with optional LLM and deterministic offline fallback."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.config import settings
from app.models.vulnerability import RemediationBriefResponse

logger = logging.getLogger(__name__)

_CWE_FIX_GUIDANCE: dict[str, tuple[str, list[str], list[str]]] = {
    "CWE-89": (
        "Unsanitized user input is concatenated or interpolated directly into a database query.",
        [
            "Replace dynamic SQL string concatenation with parameterized queries or prepared statements.",
            "Validate and type-cast incoming request parameters at the API boundary.",
            "Enforce least-privilege database roles for the application service account.",
        ],
        [
            "Replay the SQLi payload from evidence[] against the endpoint and confirm a clean 400/empty result without SQL syntax errors.",
            "Verify parameterized query usage in code review and re-run SAST/DAST scan.",
        ],
    ),
    "CWE-79": (
        "Untrusted input is reflected or rendered in an HTML/DOM context without context-aware output encoding.",
        [
            "Apply context-aware HTML/attribute/JS escaping before rendering user-controlled values.",
            "Enforce a strict Content-Security-Policy (CSP) header blocking inline scripts.",
            "Use framework-safe templating bindings instead of raw HTML injection.",
        ],
        [
            "Submit the XSS payload from evidence[] and confirm `<script>` / event handlers render as literal text.",
            "Inspect response headers for Content-Security-Policy and re-run ZAP/Nuclei.",
        ],
    ),
    "CWE-22": (
        "File path input is joined directly with filesystem operations without canonicalization or directory allowlisting.",
        [
            "Resolve the canonical path (`Path.resolve()`) and verify it remains strictly inside the intended base directory.",
            "Reject inputs containing `..`, null bytes, or URL-encoded traversal sequences.",
        ],
        [
            "Test traversal payloads (`../`, `%2e%2e`) and confirm HTTP 400/403.",
            "Confirm no sensitive host files (e.g., `/etc/passwd`) are accessible.",
        ],
    ),
    "CWE-502": (
        "Unsafe deserialization or vulnerable dependency evaluation allows remote code execution.",
        [
            "Upgrade the affected library/component to the vendor-patched version immediately.",
            "Disable unsafe JNDI/deserialization lookups and restrict untrusted input parsing.",
        ],
        [
            "Confirm upgraded dependency version in lockfile (`package-lock.json` / `pom.xml` / `requirements.txt`).",
            "Re-run Trivy/Nuclei to verify the CVE no longer triggers.",
        ],
    ),
}


def _build_offline_brief(doc: dict[str, Any]) -> RemediationBriefResponse:
    """Generate a deterministic structured developer fix brief without external APIs."""
    vuln_id = str(doc["_id"])
    title = str(doc.get("title", "Vulnerability"))
    cve_id = doc.get("cve_id")
    cwe_id = str(doc.get("cwe_id") or "").upper()
    host = doc.get("host", "unknown-host")
    path = doc.get("normalized_path", "/")
    sources = doc.get("sources", [])
    evidence = doc.get("evidence", [])
    desc = str(doc.get("description") or "").strip()

    if cwe_id in _CWE_FIX_GUIDANCE:
        root_cause, fix_steps, checklist = _CWE_FIX_GUIDANCE[cwe_id]
    elif cve_id:
        root_cause = (
            f"Vulnerable dependency or component ({cve_id}) exposed on `{host}{path}`. "
            + (desc[:220] if desc else "")
        ).strip()
        fix_steps = [
            f"Upgrade the vulnerable package/service affected by {cve_id} to the latest patched release.",
            "Rebuild and redeploy the container/artifact, then re-scan to confirm remediation.",
            "If an immediate upgrade is blocked, apply vendor-recommended virtual patching or restrict network exposure.",
        ]
        checklist = [
            f"Verify patched version is deployed on `{host}`.",
            "Re-run Trivy/Nuclei against the updated build and confirm finding no longer appears.",
        ]
    else:
        root_cause = desc[:260] if desc else f"Security weakness detected on `{host}{path}`."
        fix_steps = [
            f"Inspect `{path}` on `{host}` and remediate the input validation, configuration, or dependency flaw.",
            "Add an automated regression test covering the reported payload/pattern.",
        ]
        checklist = [
            "Confirm fix in local/staging environment using the captured evidence snippets.",
            "Re-ingest fresh scan output to verify resolution.",
        ]

    evidence_summary = (
        f"Corroborated by {', '.join(sources) or 'scanner'} ({doc.get('occurrence_count', 1)} occurrence(s)). "
        + (
            f"Key proof: {evidence[0][:200]}"
            if evidence
            else "No raw payload snippet captured; inspect endpoint configuration."
        )
    )

    md_lines = [
        f"## Fix Brief: {title}",
        f"- **Target:** `{host}{path}`",
        f"- **Identifiers:** {cve_id or 'No CVE'} / {cwe_id or 'No CWE'} | **SSVC:** `{doc.get('ssvc_decision', 'Track')}`",
        f"- **Sources:** {', '.join(sources)}",
        "",
        "### Root Cause",
        root_cause,
        "",
        "### Merged Evidence Summary",
        evidence_summary,
        "",
        "### Recommended Fix Steps",
        *[f"1. {step}" for step in fix_steps],
        "",
        "### Verification Checklist",
        *[f"- [ ] {item}" for item in checklist],
    ]

    return RemediationBriefResponse(
        vulnerability_id=vuln_id,
        title=title,
        root_cause=root_cause,
        merged_evidence_summary=evidence_summary,
        recommended_fix_steps=fix_steps,
        verification_checklist=checklist,
        markdown_brief="\n".join(md_lines),
        generator_mode="offline_template",
    )


async def generate_remediation_brief(doc: dict[str, Any]) -> RemediationBriefResponse:
    """Generate a remediation brief via optional Gemini/OpenAI API or offline fallback."""
    offline = _build_offline_brief(doc)

    prompt = (
        "Produce a concise, actionable developer fix brief in plain markdown for:\n"
        f"Title: {doc.get('title')}\n"
        f"CVE/CWE: {doc.get('cve_id')} / {doc.get('cwe_id')}\n"
        f"Endpoint: {doc.get('host')}{doc.get('normalized_path')}\n"
        f"Sources: {doc.get('sources')}\n"
        f"Evidence: {doc.get('evidence', [])[:3]}\n"
        f"Description: {str(doc.get('description', ''))[:500]}"
    )

    if settings.gemini_api_key:
        try:
            url = (
                "https://generativelanguage.googleapis.com/v1beta/models/"
                f"gemini-2.0-flash:generateContent?key={settings.gemini_api_key}"
            )
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.post(
                    url,
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                )
                resp.raise_for_status()
                text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                return offline.model_copy(
                    update={"markdown_brief": text, "generator_mode": "llm_gemini"}
                )
        except Exception as exc:
            logger.warning("Gemini remediation brief failed (%s); using offline template.", exc)

    if settings.openai_api_key:
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {settings.openai_api_key}"},
                    json={
                        "model": "gpt-4o-mini",
                        "messages": [{"role": "user", "content": prompt}],
                    },
                )
                resp.raise_for_status()
                text = resp.json()["choices"][0]["message"]["content"]
                return offline.model_copy(
                    update={"markdown_brief": text, "generator_mode": "llm_openai"}
                )
        except Exception as exc:
            logger.warning("OpenAI remediation brief failed (%s); using offline template.", exc)

    return offline

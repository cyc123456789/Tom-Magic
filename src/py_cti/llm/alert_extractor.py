import json
import re
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from py_cti.config import settings

_llm = ChatOpenAI(
    base_url=settings.lmstudio_base_url,
    model=settings.lmstudio_model,
    api_key="lm-studio",
    temperature=0.0,
    timeout=120,
    max_retries=1,
)

_EXTRACT_PROMPT = ChatPromptTemplate.from_template("""Extract all network Indicators of Compromise (IOCs) from the security alert below.

Rules:
- INCLUDE: public IPv4 addresses, domain names, file hashes (MD5/SHA1/SHA256), full URLs, attacker email addresses
- EXCLUDE: RFC1918 private IPs (10.x.x.x, 172.16-31.x.x, 192.168.x.x), 127.x.x.x, localhost, internal hostnames without a public TLD

Return ONLY a valid JSON array of strings. No explanation. No markdown.
Example: ["1.2.3.4", "evil.com", "d41d8cd98f00b204e9800998ecf8427e"]
Return [] if no IOCs found.

Alert:
{alert_text}

JSON array:""")

_SUMMARY_PROMPT = ChatPromptTemplate.from_template("""You are a senior SOC analyst performing alert triage.
{lang_instruction}

Based on the SIEM alert and threat intelligence enrichment below, produce a structured triage report:

1. **Risk Level**: Critical / High / Medium / Low / Informational — with one-sentence justification
2. **Key Findings**: 2–4 bullet points synthesizing what the intelligence shows
3. **Recommended Actions**: 2–3 immediate SOC actions

---
Alert (excerpt):
{alert_excerpt}

Extracted IOCs: {iocs}

OpenCTI enrichment:
{pivot_summary}
---

Be concise and actionable. Do not repeat raw data — synthesize it.
""")

_LANG_INSTRUCTIONS = {
    "zh-TW": "You MUST write all output in Traditional Chinese (繁體中文). Keep IOCs, ATT&CK IDs, and technical identifiers in English.",
    "en":    "Write all output in English.",
}


def extract_iocs_from_alert(alert_text: str) -> list[str]:
    chain = _EXTRACT_PROMPT | _llm | StrOutputParser()
    raw = chain.invoke({"alert_text": alert_text[:4000]}).strip()
    try:
        match = re.search(r'\[.*?\]', raw, re.DOTALL)
        if match:
            iocs = json.loads(match.group())
            return [str(i).strip() for i in iocs if isinstance(i, str) and i.strip()]
    except Exception:
        pass
    return []


def generate_alert_summary(
    alert_text: str,
    iocs: list[str],
    pivot_results: list[dict],
    lang: str = "en",
) -> str:
    found = [p for p in pivot_results if p.get("found")]
    pivot_lines = []
    for p in found[:6]:
        actors  = ", ".join(e["name"] for e in (p.get("threat_actors") or [])[:3])
        malware = ", ".join(e["name"] for e in (p.get("malware") or [])[:3])
        line = f"- {p['ioc']} ({p['type']})"
        if actors:  line += f" — actors: {actors}"
        if malware: line += f"; malware: {malware}"
        pivot_lines.append(line)

    pivot_summary = (
        "\n".join(pivot_lines)
        if pivot_lines
        else "No IOCs matched in OpenCTI threat intelligence database."
    )

    chain = _SUMMARY_PROMPT | _llm | StrOutputParser()
    return chain.invoke({
        "lang_instruction": _LANG_INSTRUCTIONS.get(lang, _LANG_INSTRUCTIONS["en"]),
        "alert_excerpt":    alert_text[:800],
        "iocs":             ", ".join(iocs) if iocs else "none extracted",
        "pivot_summary":    pivot_summary,
    })

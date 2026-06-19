from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from py_cti.config import settings

_llm = ChatOpenAI(
    base_url=settings.lmstudio_base_url,
    model=settings.lmstudio_model,
    api_key="lm-studio",
    temperature=0.2,
    timeout=180,
    max_retries=1,
)

_LANG_INSTRUCTIONS = {
    "zh-TW": "You MUST write the entire summary in Traditional Chinese (繁體中文).",
    "en":    "Write the summary in English.",
}

_PROMPT = ChatPromptTemplate.from_template("""You are a senior Cyber Threat Intelligence analyst.
{lang_instruction}

Write a concise threat actor brief (4–6 sentences) for a security operations team covering:
- Who this actor is and their known motivations
- Most notable TTPs and malware used
- Recent activity based on the reports listed
- Current threat assessment

--- Threat Actor Profile ---
Name: {name}
Aliases: {aliases}
Sophistication: {sophistication}
Primary motivation: {motivation}
TTPs: {ttps}
Malware / Tools: {malware}
Target sectors: {sectors}
Target countries: {countries}

--- Recent Reports ({report_count} total) ---
{reports}
---

Write the brief now. Be direct and actionable. Do not repeat the raw data — synthesize it.
""")


def generate_actor_summary(profile: dict, lang: str = "en") -> str:
    ttps = ", ".join(
        f"{e.get('mitre_id', '')} {e['name']}".strip()
        for e in (profile.get("ttps") or [])[:10]
    ) or "unknown"

    malware = ", ".join(
        e["name"] for e in (profile.get("malware") or [])[:8]
        + (profile.get("tools") or [])[:5]
    ) or "unknown"

    sectors = ", ".join(
        e["name"] for e in (profile.get("sectors") or [])[:6]
    ) or "unknown"

    countries = ", ".join(
        e["name"] for e in (profile.get("countries") or [])[:6]
    ) or "unknown"

    reports = profile.get("reports") or []
    report_lines = "\n".join(
        f"- [{r['published'] or 'n/d'}] {r['name']}"
        + (f": {r['description'][:120]}…" if r.get("description") else "")
        for r in reports[:8]
    ) or "No reports available."

    chain = _PROMPT | _llm | StrOutputParser()
    return chain.invoke({
        "lang_instruction": _LANG_INSTRUCTIONS.get(lang, _LANG_INSTRUCTIONS["en"]),
        "name": profile.get("name", ""),
        "aliases": ", ".join(profile.get("aliases") or []) or "none",
        "sophistication": profile.get("sophistication") or "unknown",
        "motivation": profile.get("primary_motivation") or "unknown",
        "ttps": ttps,
        "malware": malware,
        "sectors": sectors,
        "countries": countries,
        "report_count": len(reports),
        "reports": report_lines,
    })

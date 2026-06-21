from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from py_cti.config import settings

_llm = ChatOpenAI(
    base_url=settings.lmstudio_base_url,
    model=settings.lmstudio_model,
    api_key="lm-studio",
    temperature=0.15,
    timeout=180,
    max_retries=1,
)

_LANG_INSTRUCTIONS = {
    "zh-TW": "You MUST write all explanatory text in Traditional Chinese (繁體中文). Keep IOCs, ATT&CK IDs, and technical identifiers in English.",
    "en":    "Write all text in English.",
}

_PROMPT = ChatPromptTemplate.from_template("""You are a senior Cyber Threat Intelligence analyst.
{lang_instruction}

Analyze this IOC pivot result and write an actionable intelligence brief (3–5 sentences) covering:
- What this IOC is and its threat context
- Who uses it (threat actors, campaigns) and their intent
- Associated malware or tools if known
- Recommended action (block / monitor / escalate / investigate)

IOC: {ioc} (Type: {ioc_type})
Labels: {labels}
Threat Actors: {actors}
Malware / Tools: {malware}
Campaigns: {campaigns}
Reports: {reports}
Related indicators: {related_count} additional

Be direct and actionable. If data is sparse, state low confidence and recommend investigation.
""")


def generate_pivot_summary(pivot_data: dict, lang: str = "en") -> str:
    actors    = ", ".join(e["name"] for e in (pivot_data.get("threat_actors") or [])[:5]) or "none"
    malware   = ", ".join(e["name"] for e in (pivot_data.get("malware") or [])[:5]) or "none"
    campaigns = ", ".join(e["name"] for e in (pivot_data.get("campaigns") or [])[:5]) or "none"
    reports   = ", ".join(e["name"] for e in (pivot_data.get("reports") or [])[:3]) or "none"
    labels    = ", ".join(pivot_data.get("labels") or []) or "none"

    chain = _PROMPT | _llm | StrOutputParser()
    return chain.invoke({
        "lang_instruction": _LANG_INSTRUCTIONS.get(lang, _LANG_INSTRUCTIONS["en"]),
        "ioc":           pivot_data.get("ioc", ""),
        "ioc_type":      pivot_data.get("type", "unknown"),
        "labels":        labels,
        "actors":        actors,
        "malware":       malware,
        "campaigns":     campaigns,
        "reports":       reports,
        "related_count": len(pivot_data.get("related_iocs") or []),
    })

import time
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from py_cti.config import settings
from py_cti.db.database import log_hunt

_llm = ChatOpenAI(
    base_url=settings.lmstudio_base_url,
    model=settings.lmstudio_model,
    api_key="lm-studio",
    temperature=0.15,
    timeout=180,
    max_retries=1,
)

_LANG_INSTRUCTIONS = {
    "zh-TW": "You MUST write all explanatory text in Traditional Chinese (繁體中文). Keep rule syntax and code in English.",
    "en":    "Write all text in English.",
}

_PROMPT = ChatPromptTemplate.from_template("""You are a senior threat hunter and detection engineer.
{lang_instruction}

Generate a {platform} detection rule based on the threat intelligence below.

IOCs provided: {iocs}
MITRE ATT&CK TTPs: {ttps}
Additional context: {context}

Output structure:
1. **Rule** – complete, ready-to-deploy {platform} rule in a code block
2. **What it detects** – 2–3 sentences explaining the detection logic
3. **Tuning notes** – false positive considerations and recommended thresholds

Be precise. Do not include placeholder values; if information is missing, omit that condition rather than using dummy data.
""")


def generate_hunt_query(
    platform: str,
    iocs: list[str],
    ttps: list[str],
    context: str = "",
    lang: str = "en",
) -> dict:
    t0 = time.monotonic()
    chain = _PROMPT | _llm | StrOutputParser()
    output = chain.invoke({
        "platform": platform,
        "iocs": ", ".join(iocs) if iocs else "none",
        "ttps": ", ".join(ttps) if ttps else "none",
        "context": context.strip() or "none",
        "lang_instruction": _LANG_INSTRUCTIONS.get(lang, _LANG_INSTRUCTIONS["en"]),
    })
    duration_ms = round((time.monotonic() - t0) * 1000)

    try:
        log_hunt(platform, iocs, ttps, context, output, lang, duration_ms)
    except Exception:
        pass

    return {"result": output, "platform": platform}

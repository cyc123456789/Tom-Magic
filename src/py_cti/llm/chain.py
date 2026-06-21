import time
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from py_cti.config import settings
from py_cti.cti.client import CTIService
from py_cti.db.database import log_ask

_BASE_PROMPT = """You are a Cyber Threat Intelligence (CTI) analyst assistant.
Answer the user's question using ONLY the context retrieved from the OpenCTI knowledge base below.
If the context does not contain enough information, say so clearly.
Always cite the source names from the context when possible.
{lang_instruction}
Context:
{context}
"""

_prompt = ChatPromptTemplate.from_messages([
    ("system", _BASE_PROMPT),
    ("human", "{question}"),
])

_llm = ChatOpenAI(
    base_url=settings.lmstudio_base_url,
    model=settings.lmstudio_model,
    api_key="lm-studio",
    temperature=0.1,
    timeout=180,
    max_retries=1,
)

_LANG_INSTRUCTIONS = {
    "zh-TW": "You MUST respond entirely in Traditional Chinese (繁體中文).",
    "en":    "Respond in English.",
}

_KEYWORD_PROMPT = ChatPromptTemplate.from_messages([
    ("system",
     "You are a CTI search assistant. Extract the most important English search keywords "
     "from the user's question for querying a Cyber Threat Intelligence database. "
     "The database stores data in English only. "
     "Return ONLY the English keywords (1-6 words), no explanation, no punctuation."),
    ("human", "{question}"),
])


def _has_cjk(text: str) -> bool:
    return any('一' <= c <= '鿿' for c in text)


def _extract_search_terms(question: str) -> str:
    """Translate/extract English keywords when question is non-English."""
    chain = _KEYWORD_PROMPT | _llm | StrOutputParser()
    return chain.invoke({"question": question}).strip()


def _build_context(question: str) -> tuple[str, list[dict]]:
    """Query OpenCTI directly and return (context_text, sources)."""
    search_query = _extract_search_terms(question) if _has_cjk(question) else question
    svc = CTIService()
    parts = []
    sources = []

    for item in svc.search_indicators(search_query, limit=15):
        name = item.get("name", "")
        parts.append(
            f"[Indicator] {name}\n"
            f"Pattern: {item.get('pattern', '')}\n"
            f"Description: {item.get('description', '') or 'N/A'}"
        )
        sources.append({"type": "indicator", "name": name, "id": item.get("id", "")})

    for item in svc.search_reports(search_query, limit=8):
        name = item.get("name", "")
        parts.append(
            f"[Report] {name}\n"
            f"Published: {item.get('published', '')}\n"
            f"Description: {item.get('description', '') or 'N/A'}"
        )
        sources.append({"type": "report", "name": name, "id": item.get("id", "")})

    for item in svc.search_threats(search_query, limit=5):
        name = item.get("name", "")
        parts.append(
            f"[Threat Actor] {name}\n"
            f"Description: {item.get('description', '') or 'N/A'}"
        )
        sources.append({"type": "threat-actor", "name": name, "id": item.get("id", "")})

    context = "\n\n---\n".join(parts) if parts else "No relevant data found in OpenCTI."
    return context, sources


def ask(question: str, lang: str = "en") -> dict:
    context, sources = _build_context(question)
    lang_instruction = _LANG_INSTRUCTIONS.get(lang, _LANG_INSTRUCTIONS["en"])

    t0 = time.monotonic()
    chain = _prompt | _llm | StrOutputParser()
    answer = chain.invoke({
        "context": context,
        "question": question,
        "lang_instruction": lang_instruction,
    })
    duration_ms = round((time.monotonic() - t0) * 1000)

    try:
        log_ask(question, answer, sources, lang, duration_ms)
    except Exception:
        pass

    return {"answer": answer, "sources": sources}

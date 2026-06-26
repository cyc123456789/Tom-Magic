import time
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from py_cti.config import settings
from py_cti.cti.client import CTIService
from py_cti.rag.vectorstore import similarity_search
from py_cti.db.database import log_ask

_BASE_PROMPT = """You are a Cyber Threat Intelligence (CTI) analyst assistant.

Rules:
- Answer ONLY from the numbered context below. Do NOT use prior knowledge or guess.
- If the context does not contain the answer, reply exactly that the knowledge base
  has no relevant information, and suggest what to search or ingest next.
- Cite the sources you use inline by their [n] number and name.
- Be concise and specific. Prefer bullet points. Never invent IOCs, dates, or names.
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
    "zh-TW": "You MUST respond entirely in Traditional Chinese (繁體中文). Keep IOCs, IDs and technical names in English.",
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


# How many items to keep from each retrieval path before merging
_VECTOR_K = 6
_KW_INDICATORS = 5
_KW_REPORTS = 4
_KW_ACTORS = 3
_MAX_CONTEXT_ITEMS = 10


def _vector_hits(question: str, search_query: str) -> list[dict]:
    """Semantic retrieval from the Chroma vector store (if populated)."""
    hits: list[dict] = []
    for q in {question, search_query}:
        try:
            for doc in similarity_search(q, k=_VECTOR_K):
                md = doc.metadata or {}
                hits.append({
                    "type": md.get("type", "doc"),
                    "name": md.get("name", ""),
                    "id":   md.get("id", ""),
                    "text": doc.page_content.strip(),
                })
        except Exception:
            # vector store empty / embedding server down → fall back to keyword only
            break
    return hits


def _keyword_hits(search_query: str) -> list[dict]:
    """Direct OpenCTI keyword retrieval (fallback + complement to vectors)."""
    svc = CTIService()
    hits: list[dict] = []
    try:
        for item in svc.search_indicators(search_query, limit=_KW_INDICATORS):
            hits.append({
                "type": "indicator", "name": item.get("name", ""), "id": item.get("id", ""),
                "text": f"Indicator: {item.get('name','')}\nPattern: {item.get('pattern','')}\n"
                        f"Description: {item.get('description','') or 'N/A'}",
            })
        for item in svc.search_reports(search_query, limit=_KW_REPORTS):
            hits.append({
                "type": "report", "name": item.get("name", ""), "id": item.get("id", ""),
                "text": f"Report: {item.get('name','')}\nPublished: {item.get('published','')}\n"
                        f"Description: {item.get('description','') or 'N/A'}",
            })
        for item in svc.search_threats(search_query, limit=_KW_ACTORS):
            hits.append({
                "type": "threat-actor", "name": item.get("name", ""), "id": item.get("id", ""),
                "text": f"Threat Actor: {item.get('name','')}\n"
                        f"Description: {item.get('description','') or 'N/A'}",
            })
    except Exception:
        pass
    return hits


def _build_context(question: str) -> tuple[str, list[dict]]:
    """Hybrid retrieval: vector RAG first, then OpenCTI keyword, merged + deduped."""
    search_query = _extract_search_terms(question) if _has_cjk(question) else question

    merged: list[dict] = []
    seen: set[str] = set()
    # vector hits first (semantically most relevant), then keyword hits
    for hit in _vector_hits(question, search_query) + _keyword_hits(search_query):
        key = hit.get("id") or hit.get("text", "")[:80]
        if key in seen or not hit.get("text"):
            continue
        seen.add(key)
        merged.append(hit)
        if len(merged) >= _MAX_CONTEXT_ITEMS:
            break

    if not merged:
        return "No relevant data found in the knowledge base.", []

    parts, sources = [], []
    for i, hit in enumerate(merged, 1):
        parts.append(f"[{i}] {hit['text']}")
        sources.append({"type": hit["type"], "name": hit["name"], "id": hit["id"]})

    return "\n\n---\n".join(parts), sources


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

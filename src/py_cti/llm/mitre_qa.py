"""AI Q&A over the local MITRE ATT&CK + CAR knowledge base.

Retrieves the most relevant techniques and CAR analytics from data/mitre.db by
keyword, builds a context block, and asks the LM Studio model to answer with
citations (T-IDs and CAR-IDs).
"""
import re
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

from py_cti.config import settings
from py_cti.db import mitre_db

_llm = ChatOpenAI(
    base_url=settings.lmstudio_base_url,
    model=settings.lmstudio_model,
    api_key="lm-studio",
    temperature=0.15,
    timeout=180,
    max_retries=1,
)

_LANG = {
    "zh-TW": "You MUST write the answer in Traditional Chinese (繁體中文). Keep ATT&CK IDs (T####), CAR IDs, tactic and technique names in English.",
    "en":    "Write the answer in English.",
}

_PROMPT = ChatPromptTemplate.from_template("""You are a MITRE ATT&CK and CAR (Cyber Analytics Repository) expert assistant.
Answer the user's question using ONLY the ATT&CK techniques and CAR analytics provided below.
Cite the relevant IDs (e.g. T1059.001, CAR-2014-04-003) inline. If the context is insufficient, say so.
{lang_instruction}

=== ATT&CK techniques ===
{techniques}

=== CAR analytics ===
{analytics}

User question: {question}

Provide a concise, well-structured answer in markdown.""")

_STOP = {
    "what", "which", "where", "when", "how", "does", "the", "and", "for", "with",
    "are", "that", "this", "from", "have", "has", "can", "you", "show", "list",
    "tell", "about", "into", "use", "used", "using", "attack", "technique",
    "techniques", "mitre", "give", "explain",
}


def _keywords(q: str) -> list[str]:
    words = re.findall(r"[A-Za-z0-9.]+", q.lower())
    kw = [w for w in words if len(w) >= 3 and w not in _STOP]
    # also keep any T#### / CAR ids verbatim from the original question
    ids = re.findall(r"\b(?:T\d{4}(?:\.\d{3})?|CAR-\d{4}-\d{2}-\d{3})\b", q, re.I)
    seen, out = set(), []
    for w in ids + kw:
        if w.lower() not in seen:
            seen.add(w.lower())
            out.append(w)
    return out[:8]


def _retrieve(q: str):
    techs: dict[str, dict] = {}
    cars: dict[str, dict] = {}
    for kw in _keywords(q) or [q]:
        for t in mitre_db.search_techniques(kw, limit=6):
            techs.setdefault(t["mitre_id"], t)
        for c in mitre_db.search_car(kw, limit=5):
            cars.setdefault(c["car_id"], c)
        if len(techs) >= 12 and len(cars) >= 8:
            break
    return list(techs.values())[:12], list(cars.values())[:8]


def _fmt_techniques(techs: list[dict]) -> str:
    if not techs:
        return "none"
    lines = []
    for t in techs:
        tactics = ", ".join(t.get("tactics") or [])
        desc = (t.get("description") or "").replace("\n", " ")[:280]
        lines.append(f"- {t['mitre_id']} {t['name']} [tactics: {tactics}]: {desc}")
    return "\n".join(lines)


def _fmt_car(cars: list[dict]) -> str:
    if not cars:
        return "none"
    lines = []
    for c in cars:
        techs = ", ".join(sorted({cov.get("technique", "") for cov in c.get("coverage") or []} - {""}))
        desc = (c.get("description") or "").replace("\n", " ")[:220]
        lines.append(f"- {c['car_id']} {c['title']} [covers: {techs}]: {desc}")
    return "\n".join(lines)


def answer_mitre_question(question: str, lang: str = "en") -> dict:
    techs, cars = _retrieve(question)
    chain = _PROMPT | _llm | StrOutputParser()
    answer = chain.invoke({
        "lang_instruction": _LANG.get(lang, _LANG["en"]),
        "techniques": _fmt_techniques(techs),
        "analytics": _fmt_car(cars),
        "question": question,
    })
    return {
        "answer": answer,
        "cited_techniques": [{"mitre_id": t["mitre_id"], "name": t["name"]} for t in techs],
        "cited_car": [{"car_id": c["car_id"], "title": c["title"]} for c in cars],
    }

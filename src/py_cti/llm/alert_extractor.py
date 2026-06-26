import json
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

Based on the SIEM alert, threat intelligence enrichment, and MITRE ATT&CK/CAR context below,
produce a structured triage report:

1. **Risk Level**: Critical / High / Medium / Low / Informational — with one-sentence justification
2. **Key Findings**: 2–4 bullet points synthesizing what the intelligence shows
3. **ATT&CK Mapping**: List the most relevant technique(s) (ID + name + tactic) identified
4. **Recommended Actions**: 2–3 immediate SOC actions (reference CAR analytics or mitigations where available)

---
Alert (excerpt):
{alert_excerpt}

Extracted IOCs: {iocs}

OpenCTI enrichment:
{pivot_summary}

MITRE ATT&CK context:
{mitre_context}

CAR detection analytics:
{car_context}
---

Be concise and actionable. Do not repeat raw data — synthesize it.
""")

_LANG_INSTRUCTIONS = {
    "zh-TW": "You MUST write all output in Traditional Chinese (繁體中文). Keep IOCs, ATT&CK IDs, CAR IDs, and technical identifiers in English.",
    "en":    "Write all output in English.",
}

# Regex to find explicit T#### or T####.### references in alert text
_TTP_RE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')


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


def _extract_ttps(alert_text: str) -> list[str]:
    """Pull explicit T#### IDs directly from the alert text (no LLM needed)."""
    return list(dict.fromkeys(_TTP_RE.findall(alert_text)))


_COMMON_WORDS = {
    "the","and","for","with","from","that","this","into","via","via",
    "alert","rule","title","description","status","detected","detection",
    "suspicious","malicious","attacker","victim","system","windows","linux",
    "event","log","host","user","process","network","file","based","using",
    "command","execution","activity","attempt","multiple","various","encoded",
    "unknown","possible","potential","enabled","disabled",
}

def _tech_keywords(alert_text: str) -> list[str]:
    """Extract distinct technical keywords likely to match MITRE technique names."""
    # CamelCase, ALL-CAPS (≥2), or mixed with digits — typical security tech names
    tokens = re.findall(r'\b[A-Z]{2,}\b|\b[A-Z][a-z]+(?:[A-Z][a-z]+)+\b|\b\w+\.exe\b|\bPS(?:Exec|Remoting|Session)\b', alert_text)
    # Also grab plain words > 5 chars that aren't common words
    plain = [w for w in re.findall(r'\b[a-zA-Z]{5,}\b', alert_text)
             if w.lower() not in _COMMON_WORDS]
    seen, result = set(), []
    for t in tokens + plain:
        tl = t.lower()
        if tl not in seen:
            seen.add(tl)
            result.append(t)
    return result[:8]


def build_mitre_context(alert_text: str) -> tuple[str, str]:
    """Return (attck_context, car_context) strings for the summary prompt."""
    tech_lines: list[str] = []
    car_lines:  list[str] = []

    # 1. Explicit T#### references in the alert
    explicit_ttps = _extract_ttps(alert_text)
    for tid in explicit_ttps[:5]:
        try:
            tech = mitre_db.get_technique(tid)
            if tech:
                tactics = ", ".join(tech.get("tactics") or [])
                mits = [m.get("name", "") for m in (tech.get("mitigations") or [])[:2]]
                mit_str = "; ".join(m for m in mits if m)
                tech_lines.append(
                    f"- {tech['mitre_id']} {tech['name']} [{tactics}]"
                    + (f"\n  Mitigations: {mit_str}" if mit_str else "")
                )
        except Exception:
            pass

    # 2. Keyword search in MITRE DB (supplement explicit TTPs)
    keywords = _tech_keywords(alert_text)
    for kw in keywords:
        if len(tech_lines) >= 5:
            break
        try:
            hits = mitre_db.search_techniques(kw, limit=3)
            for h in hits:
                tid = h.get("mitre_id", "")
                if tid and not any(tid in ln for ln in tech_lines):
                    tactics = ", ".join(h.get("tactics") or [])
                    tech_lines.append(f"- {tid} {h['name']} [{tactics}]")
        except Exception:
            pass

    # 3. CAR analytics via keyword search
    car_seen: set[str] = set()
    for kw in keywords:
        if len(car_lines) >= 4:
            break
        try:
            cars = mitre_db.search_car(kw, limit=3)
            for c in cars:
                cid = c.get("car_id", "")
                if cid and cid not in car_seen:
                    car_seen.add(cid)
                    impls = [i.get("type", "") for i in (c.get("implementations") or [])[:2]]
                    impl_str = ", ".join(i for i in impls if i)
                    car_lines.append(
                        f"- {cid} {c['title']}"
                        + (f" [{impl_str}]" if impl_str else "")
                    )
        except Exception:
            pass

    attck_ctx = "\n".join(tech_lines) if tech_lines else "No direct ATT&CK techniques identified."
    car_ctx   = "\n".join(car_lines)  if car_lines  else "No matching CAR analytics found."
    return attck_ctx, car_ctx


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

    mitre_ctx, car_ctx = build_mitre_context(alert_text)

    chain = _SUMMARY_PROMPT | _llm | StrOutputParser()
    return chain.invoke({
        "lang_instruction": _LANG_INSTRUCTIONS.get(lang, _LANG_INSTRUCTIONS["en"]),
        "alert_excerpt":    alert_text[:800],
        "iocs":             ", ".join(iocs) if iocs else "none extracted",
        "pivot_summary":    pivot_summary,
        "mitre_context":    mitre_ctx,
        "car_context":      car_ctx,
    })

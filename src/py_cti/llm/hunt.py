import re
import time
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from py_cti.config import settings
from py_cti.db.database import log_hunt
from py_cti.db import mitre_db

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

=== MITRE ATT&CK reference (from local knowledge base) ===
{attack_ref}

=== MITRE CAR detection analytics reference (reuse this proven detection logic) ===
{car_ref}

Ground the rule in the ATT&CK techniques and CAR analytics above: reuse the data
sources, fields and detection logic they describe, and cite the relevant T-IDs and
CAR-IDs in the explanation. If the references are empty, rely on the IOCs/TTPs given.

Output structure:
1. **Rule** – complete, ready-to-deploy {platform} rule in a code block
2. **What it detects** – 2–3 sentences explaining the detection logic, citing ATT&CK/CAR IDs
3. **Tuning notes** – false positive considerations and recommended thresholds

Be precise. Do not include placeholder values; if information is missing, omit that condition rather than using dummy data.
""")


def _enrich_from_kb(ttps: list[str]) -> tuple[str, str]:
    """Look up ATT&CK technique details + related CAR analytics from mitre.db."""
    attack_lines: list[str] = []
    car_by_id: dict[str, dict] = {}
    seen_tech: set[str] = set()

    for raw in ttps:
        # accept "T1059.001", "T1059", or "T1059 - Command and Scripting"
        m = re.search(r"T\d{4}(?:\.\d{3})?", raw or "", re.I)
        if not m:
            continue
        tid = m.group(0).upper()
        base = tid.split(".")[0]

        if tid not in seen_tech:
            seen_tech.add(tid)
            tech = mitre_db.get_technique(tid) or mitre_db.get_technique(base)
            if tech:
                tactics = ", ".join(tech.get("tactics") or [])
                ds = ", ".join((tech.get("data_sources") or [])[:6])
                det = (tech.get("detection") or "").replace("\n", " ")[:300]
                attack_lines.append(
                    f"- {tech['mitre_id']} {tech['name']} [tactics: {tactics}]"
                    + (f" | data sources: {ds}" if ds else "")
                    + (f" | detection: {det}" if det else "")
                )

        # CAR analytics whose coverage references this technique
        for car in mitre_db.search_car(base, limit=6):
            covers = {c.get("technique", "") for c in car.get("coverage") or []}
            if base in covers or tid in covers:
                car_by_id.setdefault(car["car_id"], car)

    car_lines = []
    for car in list(car_by_id.values())[:8]:
        impl_types = ", ".join(sorted({i.get("type", "") for i in car.get("implementations") or []} - {""}))
        desc = (car.get("description") or "").replace("\n", " ")[:240]
        car_lines.append(
            f"- {car['car_id']} {car['title']}"
            + (f" [{impl_types}]" if impl_types else "")
            + (f": {desc}" if desc else "")
        )

    return (
        "\n".join(attack_lines) or "none",
        "\n".join(car_lines) or "none",
    )


def generate_hunt_query(
    platform: str,
    iocs: list[str],
    ttps: list[str],
    context: str = "",
    lang: str = "en",
) -> dict:
    t0 = time.monotonic()
    try:
        attack_ref, car_ref = _enrich_from_kb(ttps)
    except Exception:
        attack_ref, car_ref = "none", "none"
    chain = _PROMPT | _llm | StrOutputParser()
    output = chain.invoke({
        "platform": platform,
        "iocs": ", ".join(iocs) if iocs else "none",
        "ttps": ", ".join(ttps) if ttps else "none",
        "context": context.strip() or "none",
        "attack_ref": attack_ref,
        "car_ref": car_ref,
        "lang_instruction": _LANG_INSTRUCTIONS.get(lang, _LANG_INSTRUCTIONS["en"]),
    })
    duration_ms = round((time.monotonic() - t0) * 1000)

    try:
        log_hunt(platform, iocs, ttps, context, output, lang, duration_ms)
    except Exception:
        pass

    return {"result": output, "platform": platform}

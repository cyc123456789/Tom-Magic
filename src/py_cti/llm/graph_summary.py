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

_LANG = {
    "zh-TW": "You MUST write all explanatory text in Traditional Chinese (繁體中文). Keep IOCs, ATT&CK IDs, malware names, and technical identifiers in English.",
    "en":    "Write all text in English.",
}

_PROMPT = ChatPromptTemplate.from_template("""You are a senior Cyber Threat Intelligence analyst.
{lang_instruction}

Analyze the following threat intelligence graph and produce a structured intelligence brief using markdown.
Cover: key threat actors and their intent, malware/tools used, campaigns linked, notable IOCs, ATT&CK TTPs if present, and overall threat severity assessment.

Seed entity: {seed}
Entities discovered: {node_count} nodes across {edge_count} relationships

Threat Actors ({actor_count}): {actors}
Malware / Tools ({malware_count}): {malware}
Campaigns ({campaign_count}): {campaigns}
Indicators ({indicator_count}): {indicators}
ATT&CK TTPs ({ttp_count}): {ttps}
Identities / Sectors ({identity_count}): {identities}
Vulnerabilities ({vuln_count}): {vulns}

Key observed relationships:
{relationships}

Write a concise brief with ## headers and bullet points (aim for 150–250 words).
If data is sparse, state that openly and recommend what additional pivoting would help.
""")


def generate_graph_summary(graph_data: dict, lang: str = "en") -> str:
    nodes = graph_data.get("nodes", [])
    edges = graph_data.get("edges", [])

    by_type: dict[str, list[str]] = {}
    node_index: dict[str, str] = {}
    for n in nodes:
        by_type.setdefault(n["type"], []).append(n["name"])
        node_index[n["id"]] = n["name"]

    def names(t: str, limit: int = 10) -> str:
        return ", ".join(by_type.get(t, [])[:limit]) or "none"

    rel_lines = []
    for e in edges[:30]:
        src = node_index.get(e["source"], "?")
        tgt = node_index.get(e["target"], "?")
        rel_lines.append(f"- {src} --[{e['label']}]--> {tgt}")

    chain = _PROMPT | _llm | StrOutputParser()
    return chain.invoke({
        "lang_instruction": _LANG.get(lang, _LANG["en"]),
        "seed":            graph_data.get("seed", ""),
        "node_count":      graph_data.get("node_count", len(nodes)),
        "edge_count":      graph_data.get("edge_count", len(edges)),
        "actor_count":     len(by_type.get("actor", [])),
        "actors":          names("actor"),
        "malware_count":   len(by_type.get("malware", [])),
        "malware":         names("malware"),
        "campaign_count":  len(by_type.get("campaign", [])),
        "campaigns":       names("campaign"),
        "indicator_count": len(by_type.get("indicator", [])),
        "indicators":      names("indicator"),
        "ttp_count":       len(by_type.get("ttp", [])),
        "ttps":            names("ttp"),
        "identity_count":  len(by_type.get("identity", [])),
        "identities":      names("identity"),
        "vuln_count":      len(by_type.get("vulnerability", [])),
        "vulns":           names("vulnerability"),
        "relationships":   "\n".join(rel_lines) or "none",
    })

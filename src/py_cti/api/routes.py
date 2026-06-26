from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from py_cti.llm.chain import ask
from py_cti.llm.hunt import generate_hunt_query
from py_cti.llm.actor_summary import generate_actor_summary
from py_cti.llm.pivot_summary import generate_pivot_summary
from py_cti.llm.alert_extractor import extract_iocs_from_alert, generate_alert_summary
from py_cti.llm.graph_summary import generate_graph_summary
from py_cti.rag.ingester import ingest_cti_query
from py_cti.cti.client import CTIService
from py_cti.cti.pivot import PivotService
from py_cti.cti.actor import ActorService
from py_cti.cti.graph import GraphService
from py_cti.db.database import get_ask_logs, get_hunt_logs, get_mitre_ask_logs, get_stats, log_ask
from py_cti.cti.dashboard import DashboardService
from py_cti.cti.attck import AttckService
from py_cti.cti.scoring import ScoringService
from py_cti.cti.compare import compare_actors
from py_cti.cti.regional import RegionalThreatService
from py_cti.cti.timeline import TimelineService
from py_cti.db import mitre_db
from py_cti.cti import mitre_fetch
from py_cti.llm.mitre_qa import answer_mitre_question

router = APIRouter()
templates = Jinja2Templates(directory="web/templates")


class QueryRequest(BaseModel):
    question: str
    lang: str = "en"


class IngestRequest(BaseModel):
    query: str


class HuntRequest(BaseModel):
    platform: str
    iocs: list[str] = []
    ttps: list[str] = []
    context: str = ""
    lang: str = "en"


class PivotSummaryRequest(BaseModel):
    pivot: dict
    lang: str = "en"


class BulkPivotRequest(BaseModel):
    iocs: list[str]


class AlertEnrichRequest(BaseModel):
    alert_text: str
    lang: str = "en"


class GraphRequest(BaseModel):
    query: str
    depth: int = 2
    max_nodes: int = 60


class GraphSummaryRequest(BaseModel):
    graph: dict
    lang: str = "en"


class ScoringRequest(BaseModel):
    iocs: list[str]


class CompareRequest(BaseModel):
    actor_a: str
    actor_b: str


@router.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {"version": request.app.state.version})


@router.post("/api/ask")
async def api_ask(body: QueryRequest):
    return ask(body.question, lang=body.lang)


@router.post("/api/ingest")
async def api_ingest(body: IngestRequest):
    count = ingest_cti_query(body.query)
    return {"ingested": count, "query": body.query}


_RAG_DEFAULT_TOPICS = [
    "malware", "ransomware", "APT", "phishing", "backdoor",
    "credential theft", "supply chain", "espionage",
    "Taiwan", "government", "critical infrastructure",
]

@router.post("/api/rag/refresh")
async def api_rag_refresh():
    total = 0
    for topic in _RAG_DEFAULT_TOPICS:
        total += ingest_cti_query(topic)
    return {"ingested": total, "topics": len(_RAG_DEFAULT_TOPICS)}


@router.get("/api/search")
async def api_search(q: str, type: str = "indicator", limit: int = 10):
    svc = CTIService()
    if type == "report":
        results = svc.search_reports(q, limit=limit)
    elif type == "threat":
        results = svc.search_threats(q, limit=limit)
    else:
        results = svc.search_indicators(q, limit=limit)
    return {"results": results, "count": len(results)}


@router.get("/api/pivot")
async def api_pivot(ioc: str):
    svc = PivotService()
    return svc.pivot(ioc)


@router.post("/api/pivot/summary")
async def api_pivot_summary(body: PivotSummaryRequest):
    summary = generate_pivot_summary(body.pivot, lang=body.lang)
    return {"summary": summary}


@router.post("/api/pivot/bulk")
async def api_pivot_bulk(body: BulkPivotRequest):
    svc = PivotService()
    results = []
    for ioc in body.iocs[:20]:
        ioc = ioc.strip()
        if not ioc:
            continue
        try:
            results.append(svc.pivot(ioc))
        except Exception:
            results.append({"ioc": ioc, "type": "Unknown", "found": False})
    return {"results": results}


@router.post("/api/alert/enrich")
async def api_alert_enrich(body: AlertEnrichRequest):
    iocs = extract_iocs_from_alert(body.alert_text)
    svc = PivotService()
    pivots = []
    for ioc in iocs[:10]:
        try:
            pivots.append(svc.pivot(ioc))
        except Exception:
            pivots.append({"ioc": ioc, "type": "Unknown", "found": False})
    summary = generate_alert_summary(body.alert_text, iocs, pivots, lang=body.lang)
    return {"iocs": iocs, "pivots": pivots, "summary": summary}


@router.get("/api/actor")
async def api_actor(name: str):
    svc = ActorService()
    return svc.get_profile(name)


@router.get("/api/actor/summary")
async def api_actor_summary(name: str, lang: str = "en"):
    svc = ActorService()
    profile = svc.get_profile(name)
    if not profile.get("found"):
        return {"summary": ""}
    summary = generate_actor_summary(profile, lang=lang)
    return {"summary": summary}


@router.post("/api/hunt")
async def api_hunt(body: HuntRequest):
    return generate_hunt_query(body.platform, body.iocs, body.ttps, body.context, lang=body.lang)


@router.get("/api/actors")
async def api_actors(limit: int = 100):
    svc = CTIService()
    items = svc.list_all_actors(limit=limit)
    result = []
    for a in items:
        result.append({
            "id":          a.get("id", ""),
            "name":        a.get("name", ""),
            "entity_type": a.get("entity_type", ""),
            "aliases":     a.get("aliases") or [],
            "description": (a.get("description") or "")[:200],
            "labels":      [l.get("value", "") for l in (a.get("objectLabel") or [])],
        })
    return {"actors": result, "count": len(result)}


@router.get("/api/logs/ask")
async def api_logs_ask(limit: int = 50, offset: int = 0):
    return {"logs": get_ask_logs(limit, offset)}


@router.get("/api/logs/mitre")
async def api_logs_mitre(limit: int = 200, offset: int = 0):
    return {"logs": get_mitre_ask_logs(limit, offset)}


@router.get("/api/logs/hunt")
async def api_logs_hunt(limit: int = 50, offset: int = 0):
    return {"logs": get_hunt_logs(limit, offset)}


@router.post("/api/graph")
async def api_graph(body: GraphRequest):
    svc = GraphService()
    return svc.build_graph(body.query, depth=body.depth, max_nodes=body.max_nodes)


@router.post("/api/graph/summary")
async def api_graph_summary(body: GraphSummaryRequest):
    summary = generate_graph_summary(body.graph, lang=body.lang)
    return {"summary": summary}


@router.get("/api/dashboard")
async def api_dashboard():
    return DashboardService().get_overview()


@router.get("/api/attck/heatmap")
async def api_attck_heatmap():
    return AttckService().get_heatmap()


@router.post("/api/ioc/score")
async def api_ioc_score(body: ScoringRequest):
    return {"results": ScoringService().score_iocs(body.iocs)}


@router.post("/api/actor/compare")
async def api_actor_compare(body: CompareRequest):
    return compare_actors(body.actor_a, body.actor_b)


@router.get("/api/regional")
async def api_regional():
    return RegionalThreatService().get_dashboard()


@router.get("/api/timeline")
async def api_timeline(name: str):
    return TimelineService().build(name)


# ── MITRE ATT&CK + CAR knowledge base ──────────────────────────────
class MitreQARequest(BaseModel):
    question: str
    lang: str = "en"


class MitreAskLogRequest(BaseModel):
    question: str
    answer: str
    sources: list[str] = []
    lang: str = "en"
    duration_ms: int = 0


@router.get("/api/mitre/stats")
async def api_mitre_stats():
    return mitre_db.get_stats()


@router.get("/api/mitre/attack")
async def api_mitre_attack(q: str = "", tactic: str = "", limit: int = 60):
    return {"results": mitre_db.search_techniques(q, tactic, limit)}


@router.get("/api/mitre/attack/{mitre_id}")
async def api_mitre_attack_detail(mitre_id: str):
    t = mitre_db.get_technique(mitre_id)
    return t or {"found": False}


@router.get("/api/mitre/car")
async def api_mitre_car(q: str = "", limit: int = 60):
    return {"results": mitre_db.search_car(q, limit)}


@router.get("/api/mitre/car/{car_id}")
async def api_mitre_car_detail(car_id: str):
    c = mitre_db.get_car(car_id)
    return c or {"found": False}


@router.get("/api/mitre/matrix")
async def api_mitre_matrix():
    return mitre_db.get_matrix()


@router.post("/api/mitre/update")
async def api_mitre_update():
    return mitre_fetch.update_all()


@router.post("/api/mitre/ask")
async def api_mitre_ask(body: MitreQARequest):
    return answer_mitre_question(body.question, lang=body.lang)


@router.post("/api/mitre/ask-log")
async def api_mitre_ask_log(body: MitreAskLogRequest):
    log_ask(
        question=f"[MITRE KB] {body.question}",
        answer=body.answer,
        sources=body.sources,
        lang=body.lang,
        duration_ms=body.duration_ms,
    )
    return {"ok": True}


@router.get("/api/logs/stats")
async def api_logs_stats():
    return get_stats()


@router.get("/api/report")
async def api_report(id: str):
    svc = CTIService()
    r = svc.get_report_detail(id)
    if not r:
        return {"found": False}
    objects = []
    for obj in (r.get("objects") or [])[:30]:
        name = obj.get("name") or obj.get("value") or obj.get("pattern") or ""
        etype = obj.get("entity_type", "")
        if name:
            objects.append({"name": name, "type": etype})
    return {
        "found":       True,
        "id":          r.get("id", ""),
        "name":        r.get("name", ""),
        "description": r.get("description") or "",
        "published":   r.get("published", ""),
        "objects":     objects,
        "labels":      [l.get("value", "") for l in (r.get("objectLabel") or [])],
    }

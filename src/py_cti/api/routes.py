from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from py_cti.llm.chain import ask
from py_cti.llm.hunt import generate_hunt_query
from py_cti.llm.actor_summary import generate_actor_summary
from py_cti.rag.ingester import ingest_cti_query
from py_cti.cti.client import CTIService
from py_cti.cti.pivot import PivotService
from py_cti.cti.actor import ActorService
from py_cti.db.database import get_ask_logs, get_hunt_logs, get_stats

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


@router.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "index.html")


@router.post("/api/ask")
async def api_ask(body: QueryRequest):
    return ask(body.question, lang=body.lang)


@router.post("/api/ingest")
async def api_ingest(body: IngestRequest):
    count = ingest_cti_query(body.query)
    return {"ingested": count, "query": body.query}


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


@router.get("/api/logs/hunt")
async def api_logs_hunt(limit: int = 50, offset: int = 0):
    return {"logs": get_hunt_logs(limit, offset)}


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

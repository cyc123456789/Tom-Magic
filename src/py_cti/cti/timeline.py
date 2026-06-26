"""Campaign / threat-actor activity timeline.

Given a threat actor or intrusion set, build a chronological timeline of:
  - the actor's own active window (first_seen / last_seen)
  - linked campaigns (with their own first_seen / last_seen)
  - related reports (by publication date)

Returns events sorted by date for rendering as a horizontal timeline.
"""
from datetime import datetime, timezone
from pycti import OpenCTIApiClient
from py_cti.config import settings


def _format_date(value) -> str:
    if not value:
        return ""
    if isinstance(value, str) and len(value) >= 10 and "-" in value[:7]:
        try:
            year = int(value[:4])
            return value[:10] if 1990 <= year <= 2100 else ""
        except ValueError:
            return ""
    try:
        ts = int(value)
        if ts <= 0:
            return ""
        if ts > 9_999_999_999:
            ts //= 1000
        if ts <= 0 or ts > 4_102_444_800:
            return ""
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")
    except (ValueError, TypeError, OSError):
        return ""


def _name(obj: dict) -> str:
    return obj.get("name") or obj.get("value") or obj.get("standard_id", "—")


class TimelineService:
    def __init__(self):
        self.client = OpenCTIApiClient(
            settings.opencti_url, settings.opencti_token, log_level="error"
        )

    def _find_actor(self, name: str) -> dict | None:
        for method in (
            lambda: self.client.threat_actor.list(search=name, first=3, getAll=False),
            lambda: self.client.intrusion_set.list(search=name, first=3, getAll=False),
            lambda: self.client.campaign.list(search=name, first=3, getAll=False),
        ):
            try:
                hits = method() or []
                if hits:
                    return hits[0]
            except Exception:
                continue
        return None

    def build(self, name: str) -> dict:
        actor = self._find_actor(name)
        if not actor:
            return {"found": False, "name": name, "events": []}

        actor_id = actor["id"]
        events: list[dict] = []

        # Actor's own activity window
        a_first = _format_date(actor.get("first_seen"))
        a_last = _format_date(actor.get("last_seen"))
        if a_first:
            events.append({
                "date": a_first,
                "type": "actor",
                "title": _name(actor),
                "detail": "首次觀察 / First seen",
                "kind": "start",
            })
        if a_last and a_last != a_first:
            events.append({
                "date": a_last,
                "type": "actor",
                "title": _name(actor),
                "detail": "最後觀察 / Last seen",
                "kind": "end",
            })

        # Relationships → campaigns
        try:
            rels = (
                self.client.stix_core_relationship.list(fromId=actor_id, first=80, getAll=False) or []
            ) + (
                self.client.stix_core_relationship.list(toId=actor_id, first=80, getAll=False) or []
            )
        except Exception:
            rels = []

        seen: set[str] = {actor_id}
        for rel in rels:
            for side in ("from", "to"):
                obj = rel.get(side) or {}
                oid = obj.get("id", "")
                etype = (obj.get("entity_type") or "").lower()
                if not oid or oid in seen or "campaign" not in etype:
                    continue
                seen.add(oid)
                # Stub objects from relationship list lack date fields; fetch full object
                try:
                    full = self.client.campaign.read(id=oid) or {}
                except Exception:
                    full = {}
                c_first = _format_date(
                    full.get("first_seen") or full.get("start_time")
                    or rel.get("start_time")
                )
                c_last = _format_date(
                    full.get("last_seen") or full.get("stop_time")
                    or rel.get("stop_time")
                )
                title = _name(full) or _name(obj)
                if c_first:
                    events.append({
                        "date": c_first,
                        "type": "campaign",
                        "title": title,
                        "detail": "攻擊行動開始 / Campaign start",
                        "kind": "start",
                    })
                if c_last and c_last != c_first:
                    events.append({
                        "date": c_last,
                        "type": "campaign",
                        "title": title,
                        "detail": "攻擊行動結束 / Campaign end",
                        "kind": "end",
                    })

        # Reports referencing the actor
        try:
            raw_reports = self.client.report.list(
                filters={
                    "mode": "and",
                    "filters": [{"key": "objectContains", "values": [actor_id]}],
                    "filterGroups": [],
                },
                first=25,
                getAll=False,
            ) or []
        except Exception:
            # objectContains filter unsupported in some OpenCTI versions
            raw_reports = []
        if not raw_reports:
            try:
                raw_reports = self.client.report.list(
                    search=_name(actor), first=25, getAll=False
                ) or []
            except Exception:
                raw_reports = []

        for r in raw_reports:
            pub = _format_date(r.get("published") or r.get("created"))
            if pub:
                events.append({
                    "date": pub,
                    "type": "report",
                    "title": r.get("name", ""),
                    "detail": "情報報告發布 / Report published",
                    "kind": "report",
                    "id": r.get("id", ""),
                })

        # Sort chronologically
        events = [e for e in events if e["date"]]
        events.sort(key=lambda e: e["date"])

        # Year range for axis
        years = sorted({e["date"][:4] for e in events})

        return {
            "found": True,
            "name": _name(actor),
            "entity_type": actor.get("entity_type", ""),
            "actor_first_seen": a_first,
            "actor_last_seen": a_last,
            "events": events,
            "event_count": len(events),
            "year_range": [years[0], years[-1]] if years else [],
            "counts": {
                "campaign": sum(1 for e in events if e["type"] == "campaign"),
                "report": sum(1 for e in events if e["type"] == "report"),
            },
        }

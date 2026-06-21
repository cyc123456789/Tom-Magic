from datetime import datetime, timezone
from pycti import OpenCTIApiClient
from py_cti.config import settings


def _name(obj: dict) -> str:
    return obj.get("name") or obj.get("value") or obj.get("standard_id", "—")


def _format_date(value) -> str:
    """Convert OpenCTI date field to YYYY-MM-DD, return '' if invalid/missing."""
    if not value:
        return ""
    # Already an ISO string like "2023-01-15T..."
    if isinstance(value, str) and len(value) >= 10 and "-" in value[:7]:
        year = int(value[:4])
        return value[:10] if 1990 <= year <= 2100 else ""
    # Numeric timestamp — OpenCTI uses milliseconds
    try:
        ts = int(value)
        if ts <= 0:
            return ""
        if ts > 9_999_999_999:   # milliseconds
            ts //= 1000
        if ts <= 0 or ts > 4_102_444_800:  # cap at year 2100
            return ""
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")
    except (ValueError, TypeError, OSError):
        return ""


class ActorService:
    def __init__(self):
        self.client = OpenCTIApiClient(
            settings.opencti_url, settings.opencti_token, log_level="error"
        )

    def get_profile(self, name: str) -> dict:
        hits: list[dict] = []
        for method in (
            lambda: self.client.threat_actor.list(search=name, first=3, getAll=False),
            lambda: self.client.intrusion_set.list(search=name, first=3, getAll=False),
        ):
            try:
                hits += method() or []
            except Exception:
                pass

        if not hits:
            return {"found": False, "name": name}

        actor = hits[0]
        actor_id = actor["id"]

        profile = {
            "found": True,
            "id": actor_id,
            "name": actor.get("name", name),
            "entity_type": actor.get("entity_type", ""),
            "aliases": actor.get("aliases") or [],
            "description": actor.get("description", ""),
            "first_seen": _format_date(actor.get("first_seen")),
            "last_seen": _format_date(actor.get("last_seen")),
            "sophistication": actor.get("sophistication", ""),
            "resource_level": actor.get("resource_level", ""),
            "primary_motivation": actor.get("primary_motivation", ""),
            "labels": [l.get("value", "") for l in (actor.get("objectLabel") or [])],
            "ttps": [],
            "malware": [],
            "tools": [],
            "campaigns": [],
            "iocs": [],
            "sectors": [],
            "countries": [],
        }

        # Fetch related reports: try STIX object filter first, fall back to name search
        try:
            raw_reports = self.client.report.list(
                filters={
                    "mode": "and",
                    "filters": [{"key": "objectContains", "values": [actor_id]}],
                    "filterGroups": [],
                },
                first=15,
                getAll=False,
            ) or []
            if not raw_reports:
                raw_reports = self.client.report.list(
                    search=profile["name"], first=15, getAll=False
                ) or []
            reports = []
            for r in raw_reports:
                pub = _format_date(r.get("published") or r.get("created"))
                reports.append({
                    "id": r.get("id", ""),
                    "name": r.get("name", ""),
                    "description": (r.get("description") or "")[:300],
                    "published": pub,
                })
            reports.sort(key=lambda x: x["published"] or "", reverse=True)
            profile["reports"] = reports
        except Exception:
            profile["reports"] = []

        # Fetch relationships
        try:
            rels = (
                self.client.stix_core_relationship.list(fromId=actor_id, first=60, getAll=False) or []
            ) + (
                self.client.stix_core_relationship.list(toId=actor_id, first=60, getAll=False) or []
            )
        except Exception:
            rels = []

        seen: set[str] = {actor_id}
        for rel in rels:
            for side in ("from", "to"):
                obj = rel.get(side) or {}
                oid = obj.get("id", "")
                if not oid or oid in seen:
                    continue
                seen.add(oid)

                etype = (obj.get("entity_type") or "").lower()
                entry = {
                    "id": oid,
                    "name": _name(obj),
                    "type": etype,
                    "mitre_id": obj.get("x_mitre_id") or "",
                }

                if "attack-pattern" in etype:
                    profile["ttps"].append(entry)
                elif "malware" in etype:
                    profile["malware"].append(entry)
                elif "tool" in etype:
                    profile["tools"].append(entry)
                elif "campaign" in etype:
                    profile["campaigns"].append(entry)
                elif any(t in etype for t in ["indicator", "domain", "ipv4", "url", "file"]):
                    profile["iocs"].append(entry)
                elif any(t in etype for t in ["sector", "identity", "organization"]):
                    profile["sectors"].append(entry)
                elif any(t in etype for t in ["location", "country", "region"]):
                    profile["countries"].append(entry)

        return profile

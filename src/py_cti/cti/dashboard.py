from pycti import OpenCTIApiClient
from py_cti.config import settings
from py_cti.db.database import get_stats


def _fmt_date(v) -> str:
    """Return first 10 chars if string, else empty string."""
    if isinstance(v, str) and len(v) >= 10:
        return v[:10]
    return ""


class DashboardService:
    def __init__(self):
        self.client = OpenCTIApiClient(
            settings.opencti_url, settings.opencti_token, log_level="error"
        )

    def get_overview(self) -> dict:
        return {
            "reports": self._get_reports(),
            "top_actors": self._get_top_actors(),
            "recent_iocs": self._get_recent_iocs(),
            "db_stats": get_stats(),
        }

    def _get_reports(self) -> list[dict]:
        try:
            raw = self.client.report.list(
                first=20, getAll=False,
                orderBy="published", orderMode="desc",
            ) or []
            raw.sort(key=lambda r: r.get("published") or "", reverse=True)
            result = []
            for r in raw[:10]:
                labels = [lbl.get("value", "") for lbl in (r.get("objectLabel") or [])]
                result.append({
                    "id": r.get("id", ""),
                    "name": r.get("name", ""),
                    "published": _fmt_date(r.get("published", "")),
                    "description": (r.get("description") or "")[:180],
                    "labels": labels[:3],
                })
            return result
        except Exception:
            return []

    def _get_top_actors(self) -> list[dict]:
        actors: list[dict] = []
        try:
            threat_actors = self.client.threat_actor.list(first=10, getAll=False) or []
            actors.extend(threat_actors)
        except Exception:
            pass
        try:
            intrusion_sets = self.client.intrusion_set.list(first=10, getAll=False) or []
            actors.extend(intrusion_sets)
        except Exception:
            pass

        # Sort by modified descending
        actors.sort(key=lambda x: x.get("modified") or "", reverse=True)

        result = []
        for a in actors[:10]:
            labels = [lbl.get("value", "") for lbl in (a.get("objectLabel") or [])]
            aliases = a.get("aliases") or []
            result.append({
                "id": a.get("id", ""),
                "name": a.get("name", ""),
                "entity_type": a.get("entity_type", ""),
                "labels": labels[:3],
                "aliases": aliases[:2],
                "modified": _fmt_date(a.get("modified", "")),
            })
        return result

    def _get_recent_iocs(self) -> list[dict]:
        try:
            raw = self.client.indicator.list(first=5, getAll=False) or []
            result = []
            for ind in raw:
                result.append({
                    "name": ind.get("name", ""),
                    "pattern": (ind.get("pattern") or "")[:80],
                    "created": _fmt_date(ind.get("created", "")),
                })
            return result
        except Exception:
            return []

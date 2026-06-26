"""Regional / state-nexus threat dashboard.

Surfaces communist-bloc (PRC / Russia / DPRK) aligned threat actors and which
of them target Taiwan and/or government & military sectors.

Attribution is done with a curated alias list (most reliable, since OpenCTI
data often lacks a clean country-of-origin field) combined with live
``targets`` relationship resolution against Taiwan / government / military
keywords.
"""
from pycti import OpenCTIApiClient
from py_cti.config import settings


# ── Curated state-nexus group aliases ──────────────────────────────────────
# Lowercased substring matching is applied against actor name + aliases.
NEXUS_GROUPS: dict[str, list[str]] = {
    "China": [
        "apt1", "apt3", "apt10", "apt12", "apt15", "apt16", "apt17", "apt19",
        "apt27", "apt30", "apt31", "apt40", "apt41", "mustang panda",
        "volt typhoon", "salt typhoon", "flax typhoon", "stone panda",
        "wicked panda", "double dragon", "winnti", "gallium", "naikon",
        "tonto team", "ta413", "reddelta", "redalpha", "aoqin dragon",
        "earth lusca", "blacktech", "tropic trooper", "gelsemium",
        "nomad panda", "deep panda", "emissary panda", "lucky mouse",
        "leviathan", "barium", "chimera", "icefog", "menupass", "stately taurus",
    ],
    "Russia": [
        "apt28", "apt29", "fancy bear", "cozy bear", "sandworm", "turla",
        "gamaredon", "berserk bear", "energetic bear", "nobelium",
        "midnight blizzard", "forest blizzard", "cozy blizzard", "voodoo bear",
        "snake", "venomous bear", "primitive bear", "ember bear", "star blizzard",
    ],
    "North Korea": [
        "lazarus", "apt37", "apt38", "kimsuky", "andariel", "bluenoroff",
        "reaper", "scarcruft", "hidden cobra", "stardust chollima",
        "velvet chollima", "diamond sleet", "sapphire sleet", "famous chollima",
    ],
}

NEXUS_FLAG = {"China": "🇨🇳", "Russia": "🇷🇺", "North Korea": "🇰🇵"}

TAIWAN_KEYWORDS = [
    "taiwan", "taipei", "republic of china", "taiwanese", "台灣", "臺灣", "台北",
]
GOV_MIL_KEYWORDS = [
    "government", "governmental", "ministry", "public administration",
    "military", "defense", "defence", "armed forces", "army", "navy",
    "air force", "intelligence", "政府", "國防", "軍", "軍方", "軍事",
]


def _aliases_blob(obj: dict) -> str:
    parts = [obj.get("name") or ""]
    parts += obj.get("aliases") or []
    parts += obj.get("x_opencti_aliases") or []
    return " ".join(parts).lower()


def _match_nexus(obj: dict) -> str | None:
    blob = _aliases_blob(obj)
    name = (obj.get("name") or "").lower()
    for nexus, aliases in NEXUS_GROUPS.items():
        for a in aliases:
            # match alias as a token in the blob, or actor name within alias
            if a in blob or (name and name in a):
                return nexus
    return None


def _kw_hit(text: str, keywords: list[str]) -> bool:
    t = (text or "").lower()
    return any(k in t for k in keywords)


class RegionalThreatService:
    def __init__(self):
        self.client = OpenCTIApiClient(
            settings.opencti_url, settings.opencti_token, log_level="error"
        )

    def _all_actors(self, limit: int = 250) -> list[dict]:
        actors: list[dict] = []
        try:
            actors += self.client.threat_actor.list(first=limit, getAll=False) or []
        except Exception:
            pass
        try:
            actors += self.client.intrusion_set.list(first=limit, getAll=False) or []
        except Exception:
            pass
        return actors

    def _targets(self, actor_id: str) -> list[dict]:
        """Return the entities this actor *targets* (locations + sectors)."""
        try:
            rels = self.client.stix_core_relationship.list(
                fromId=actor_id,
                relationship_type="targets",
                first=50,
                getAll=False,
            ) or []
        except Exception:
            rels = []
        out = []
        for rel in rels:
            obj = rel.get("to") or {}
            name = obj.get("name") or obj.get("value") or ""
            if name:
                out.append({"name": name, "type": (obj.get("entity_type") or "")})
        return out

    def get_dashboard(self) -> dict:
        actors = self._all_actors()

        # de-dup by id
        seen_ids: set[str] = set()
        groups: list[dict] = []

        for a in actors:
            aid = a.get("id", "")
            if not aid or aid in seen_ids:
                continue
            nexus = _match_nexus(a)
            if not nexus:
                continue
            seen_ids.add(aid)

            targets = self._targets(aid)
            target_names = [t["name"] for t in targets]
            joined = " ".join(target_names)

            # also consider the description for keyword hints
            desc = a.get("description") or ""

            hits_taiwan = _kw_hit(joined, TAIWAN_KEYWORDS) or _kw_hit(desc, TAIWAN_KEYWORDS)
            hits_govmil = _kw_hit(joined, GOV_MIL_KEYWORDS) or _kw_hit(desc, GOV_MIL_KEYWORDS)

            tw_targets = [n for n in target_names if _kw_hit(n, TAIWAN_KEYWORDS)]
            gm_targets = [n for n in target_names if _kw_hit(n, GOV_MIL_KEYWORDS)]

            groups.append({
                "id": aid,
                "name": a.get("name", ""),
                "entity_type": a.get("entity_type", ""),
                "nexus": nexus,
                "flag": NEXUS_FLAG.get(nexus, "🏴"),
                "aliases": (a.get("aliases") or [])[:4],
                "labels": [l.get("value", "") for l in (a.get("objectLabel") or [])][:4],
                "targets_taiwan": hits_taiwan,
                "targets_gov_mil": hits_govmil,
                "taiwan_targets": tw_targets[:5],
                "gov_mil_targets": gm_targets[:6],
                "target_count": len(target_names),
                "all_targets": target_names[:12],
            })

            if len(groups) >= 60:
                break

        # sort: Taiwan-targeting first, then gov/mil, then by target count
        groups.sort(
            key=lambda g: (
                g["targets_taiwan"],
                g["targets_gov_mil"],
                g["target_count"],
            ),
            reverse=True,
        )

        # related Taiwan reports (best-effort full-text search)
        tw_reports = self._taiwan_reports()

        by_nexus: dict[str, int] = {}
        for g in groups:
            by_nexus[g["nexus"]] = by_nexus.get(g["nexus"], 0) + 1

        return {
            "groups": groups,
            "taiwan_reports": tw_reports,
            "stats": {
                "total_nexus_groups": len(groups),
                "targeting_taiwan": sum(1 for g in groups if g["targets_taiwan"]),
                "targeting_gov_mil": sum(1 for g in groups if g["targets_gov_mil"]),
                "by_nexus": by_nexus,
            },
        }

    def _taiwan_reports(self) -> list[dict]:
        out: list[dict] = []
        try:
            raw = self.client.report.list(
                search="Taiwan", first=20, getAll=False,
                orderBy="published", orderMode="desc",
            ) or []
            raw.sort(key=lambda r: r.get("published") or "", reverse=True)
            for r in raw[:10]:
                pub = r.get("published") or r.get("created") or ""
                out.append({
                    "id": r.get("id", ""),
                    "name": r.get("name", ""),
                    "published": pub[:10] if isinstance(pub, str) and len(pub) >= 10 else "",
                    "description": (r.get("description") or "")[:160],
                })
        except Exception:
            pass
        return out

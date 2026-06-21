import re
from pycti import OpenCTIApiClient
from py_cti.config import settings


def _is_ioc(value: str) -> bool:
    v = value.strip()
    return bool(re.match(
        r'^\d{1,3}(?:\.\d{1,3}){3}$'
        r'|^[a-fA-F0-9]{64}$'
        r'|^[a-fA-F0-9]{40}$'
        r'|^[a-fA-F0-9]{32}$'
        r'|^https?://'
        r'|^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z]{2,})+$',
        v,
    ))


def _name(obj: dict) -> str:
    return (
        obj.get("name")
        or obj.get("value")
        or obj.get("observable_value")
        or obj.get("standard_id", "?")
    )


def _classify(entity_type: str) -> str:
    et = entity_type.lower()
    if any(t in et for t in ["threat-actor", "intrusion-set"]):
        return "actor"
    if any(t in et for t in ["malware", "tool"]):
        return "malware"
    if "campaign" in et:
        return "campaign"
    if any(t in et for t in ["indicator", "domain", "ipv4", "url", "file", "observable"]):
        return "indicator"
    if "attack-pattern" in et:
        return "ttp"
    if "report" in et:
        return "report"
    if any(t in et for t in ["identity", "sector", "organization", "individual"]):
        return "identity"
    if "vulnerability" in et:
        return "vulnerability"
    return "other"


class GraphService:
    def __init__(self):
        self.client = OpenCTIApiClient(
            settings.opencti_url, settings.opencti_token, log_level="error"
        )

    def _search_seed(self, seed: str) -> list[dict]:
        hits: list[dict] = []
        if _is_ioc(seed):
            for method in (
                lambda: self.client.indicator.list(search=seed, first=3, getAll=False),
                lambda: self.client.stix_cyber_observable.list(search=seed, first=3, getAll=False),
            ):
                try:
                    hits += method() or []
                except Exception:
                    pass
        else:
            for method in (
                lambda: self.client.threat_actor.list(search=seed, first=3, getAll=False),
                lambda: self.client.intrusion_set.list(search=seed, first=3, getAll=False),
                lambda: self.client.campaign.list(search=seed, first=3, getAll=False),
                lambda: self.client.malware.list(search=seed, first=3, getAll=False),
                lambda: self.client.identity.list(search=seed, first=3, getAll=False),
            ):
                try:
                    hits += method() or []
                except Exception:
                    pass
        return hits

    def _get_rels(self, entity_id: str) -> list[dict]:
        rels: list[dict] = []
        try:
            rels += self.client.stix_core_relationship.list(fromId=entity_id, first=30, getAll=False) or []
        except Exception:
            pass
        try:
            rels += self.client.stix_core_relationship.list(toId=entity_id, first=30, getAll=False) or []
        except Exception:
            pass
        return rels

    def build_graph(self, seed: str, depth: int = 2, max_nodes: int = 60) -> dict:
        depth = min(depth, 3)
        max_nodes = min(max_nodes, 80)

        nodes: dict[str, dict] = {}
        edges: dict[str, dict] = {}

        seed_hits = self._search_seed(seed)
        if not seed_hits:
            return {"found": False, "seed": seed, "nodes": [], "edges": []}

        seed_entity = seed_hits[0]
        seed_id = seed_entity["id"]
        seed_etype = seed_entity.get("entity_type", "")

        nodes[seed_id] = {
            "id": seed_id,
            "name": _name(seed_entity)[:50],
            "type": _classify(seed_etype),
            "entity_type": seed_etype,
            "hop": 0,
        }

        queue = [seed_id]
        visited: set[str] = {seed_id}

        for hop in range(1, depth + 1):
            if len(nodes) >= max_nodes:
                break
            next_queue: list[str] = []
            for entity_id in queue:
                if len(nodes) >= max_nodes:
                    break
                for rel in self._get_rels(entity_id):
                    from_obj = rel.get("from") or {}
                    to_obj   = rel.get("to") or {}
                    from_id  = from_obj.get("id", "")
                    to_id    = to_obj.get("id", "")

                    other = to_obj if from_id == entity_id else from_obj
                    other_id = other.get("id", "")
                    if not other_id or other_id in visited:
                        continue
                    visited.add(other_id)

                    etype = other.get("entity_type", "")
                    node_type = _classify(etype)

                    nodes[other_id] = {
                        "id": other_id,
                        "name": _name(other)[:50],
                        "type": node_type,
                        "entity_type": etype,
                        "hop": hop,
                    }

                    rel_id = rel.get("id") or f"{from_id}__{to_id}"
                    if rel_id not in edges:
                        edges[rel_id] = {
                            "id": rel_id,
                            "source": from_id,
                            "target": to_id,
                            "label": rel.get("relationship_type") or "relates-to",
                        }

                    if node_type not in ("report", "other"):
                        next_queue.append(other_id)

                    if len(nodes) >= max_nodes:
                        break
            queue = next_queue

        return {
            "found": True,
            "seed": seed,
            "seed_id": seed_id,
            "nodes": list(nodes.values()),
            "edges": list(edges.values()),
            "node_count": len(nodes),
            "edge_count": len(edges),
        }

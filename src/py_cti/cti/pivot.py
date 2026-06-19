import re
from pycti import OpenCTIApiClient
from py_cti.config import settings


def _detect_type(value: str) -> str:
    v = value.strip()
    if re.match(r'^\d{1,3}(?:\.\d{1,3}){3}$', v):
        return "IPv4 Address"
    if re.match(r'^[a-fA-F0-9]{64}$', v):
        return "File SHA-256"
    if re.match(r'^[a-fA-F0-9]{40}$', v):
        return "File SHA-1"
    if re.match(r'^[a-fA-F0-9]{32}$', v):
        return "File MD5"
    if re.match(r'^https?://', v):
        return "URL"
    if re.match(r'^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z]{2,})+$', v):
        return "Domain"
    return "Unknown"


def _name(obj: dict) -> str:
    return (
        obj.get("name")
        or obj.get("value")
        or obj.get("observable_value")
        or obj.get("standard_id", "—")
    )


class PivotService:
    def __init__(self):
        self.client = OpenCTIApiClient(
            settings.opencti_url, settings.opencti_token, log_level="error"
        )

    def pivot(self, ioc: str) -> dict:
        ioc = ioc.strip()
        result = {
            "ioc": ioc,
            "type": _detect_type(ioc),
            "found": False,
            "threat_actors": [],
            "malware": [],
            "campaigns": [],
            "reports": [],
            "related_iocs": [],
            "labels": [],
        }

        # Search as indicator and observable
        hits: list[dict] = []
        for method in (
            lambda: self.client.indicator.list(search=ioc, first=5, getAll=False),
            lambda: self.client.stix_cyber_observable.list(search=ioc, first=5, getAll=False),
        ):
            try:
                hits += method() or []
            except Exception:
                pass

        if not hits:
            return result

        result["found"] = True
        result["labels"] = [
            lbl.get("value", "") for lbl in (hits[0].get("objectLabel") or [])
        ]

        seen: set[str] = {h["id"] for h in hits}

        for hit in hits[:3]:
            try:
                rels = (
                    self.client.stix_core_relationship.list(fromId=hit["id"], first=40, getAll=False) or []
                ) + (
                    self.client.stix_core_relationship.list(toId=hit["id"], first=40, getAll=False) or []
                )
            except Exception:
                continue

            for rel in rels:
                for side in ("from", "to"):
                    obj = rel.get(side) or {}
                    oid = obj.get("id", "")
                    if not oid or oid in seen:
                        continue
                    seen.add(oid)

                    etype = (obj.get("entity_type") or "").lower()
                    entry = {"id": oid, "name": _name(obj), "type": etype}

                    if any(t in etype for t in ["threat-actor", "intrusion-set"]):
                        result["threat_actors"].append(entry)
                    elif any(t in etype for t in ["malware", "tool"]):
                        result["malware"].append(entry)
                    elif "campaign" in etype:
                        result["campaigns"].append(entry)
                    elif "report" in etype:
                        result["reports"].append({**entry, "description": obj.get("description", "")})
                    elif any(t in etype for t in ["indicator", "domain", "ipv4", "url", "file"]):
                        result["related_iocs"].append(entry)

        return result

from pycti import OpenCTIApiClient
from py_cti.config import settings


def get_client() -> OpenCTIApiClient:
    return OpenCTIApiClient(settings.opencti_url, settings.opencti_token)


class CTIService:
    def __init__(self):
        self.client = get_client()

    def search_indicators(self, query: str, limit: int = 20) -> list[dict]:
        result = self.client.indicator.list(
            search=query,
            first=limit,
            getAll=False,
        )
        return result

    def search_reports(self, query: str, limit: int = 10) -> list[dict]:
        result = self.client.report.list(
            search=query,
            first=limit,
            getAll=False,
        )
        return result

    def search_threats(self, query: str, limit: int = 10) -> list[dict]:
        result = self.client.threat_actor.list(
            search=query,
            first=limit,
            getAll=False,
        )
        return result

    def list_all_actors(self, limit: int = 100) -> list[dict]:
        actors = self.client.threat_actor.list(first=limit, getAll=False) or []
        intrusion = self.client.intrusion_set.list(first=limit, getAll=False) or []
        combined = actors + intrusion
        combined.sort(key=lambda x: (x.get("name") or "").lower())
        return combined

    def get_report_detail(self, report_id: str) -> dict:
        return self.client.report.read(id=report_id) or {}

    def get_stix_bundle(self, entity_id: str) -> dict:
        return self.client.stix2.export_entity("Stix-Domain-Object", entity_id)

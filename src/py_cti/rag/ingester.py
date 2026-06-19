from langchain_core.documents import Document
from py_cti.cti.client import CTIService
from py_cti.rag.vectorstore import ingest_documents


def _indicator_to_doc(item: dict) -> Document:
    content = (
        f"Indicator: {item.get('name', '')}\n"
        f"Pattern: {item.get('pattern', '')}\n"
        f"Description: {item.get('description', '')}\n"
        f"Valid from: {item.get('valid_from', '')}"
    )
    return Document(
        page_content=content,
        metadata={"id": item.get("id", ""), "type": "indicator", "name": item.get("name", "")},
    )


def _report_to_doc(item: dict) -> Document:
    content = (
        f"Report: {item.get('name', '')}\n"
        f"Description: {item.get('description', '')}\n"
        f"Published: {item.get('published', '')}"
    )
    return Document(
        page_content=content,
        metadata={"id": item.get("id", ""), "type": "report", "name": item.get("name", "")},
    )


def ingest_cti_query(query: str) -> int:
    svc = CTIService()
    docs: list[Document] = []

    indicators = svc.search_indicators(query, limit=20)
    docs.extend(_indicator_to_doc(i) for i in indicators)

    reports = svc.search_reports(query, limit=10)
    docs.extend(_report_to_doc(r) for r in reports)

    if docs:
        ingest_documents(docs)
    return len(docs)

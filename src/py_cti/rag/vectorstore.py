import hashlib
from langchain_openai import OpenAIEmbeddings
from langchain_chroma import Chroma
from langchain_core.documents import Document
from py_cti.config import settings


def get_embeddings() -> OpenAIEmbeddings:
    return OpenAIEmbeddings(
        base_url=settings.lmstudio_base_url,
        model=settings.lmstudio_embed_model,
        api_key="lm-studio",
        check_embedding_ctx_length=False,
    )


def get_vectorstore() -> Chroma:
    return Chroma(
        collection_name="cti_knowledge",
        embedding_function=get_embeddings(),
        persist_directory=settings.chroma_persist_dir,
    )


def _doc_id(doc: Document) -> str:
    """Stable id so repeated ingests upsert instead of duplicating."""
    md = doc.metadata or {}
    base = md.get("id") or hashlib.sha1(doc.page_content.encode("utf-8")).hexdigest()
    return f"{md.get('type', 'doc')}:{base}"


def ingest_documents(docs: list[Document]) -> int:
    """Upsert documents by stable id; returns count actually written."""
    if not docs:
        return 0
    # de-dupe within this batch by id
    by_id: dict[str, Document] = {}
    for d in docs:
        by_id[_doc_id(d)] = d
    ids = list(by_id.keys())
    store = get_vectorstore()
    store.add_documents(list(by_id.values()), ids=ids)
    return len(ids)


def similarity_search(query: str, k: int = 5) -> list[Document]:
    store = get_vectorstore()
    return store.similarity_search(query, k=k)

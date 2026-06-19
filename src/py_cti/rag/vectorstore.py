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


def ingest_documents(docs: list[Document]) -> None:
    store = get_vectorstore()
    store.add_documents(docs)


def similarity_search(query: str, k: int = 5) -> list[Document]:
    store = get_vectorstore()
    return store.similarity_search(query, k=k)

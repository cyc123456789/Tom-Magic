import logging
from importlib.metadata import version as pkg_version
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from py_cti.api.routes import router
from py_cti.config import settings
from py_cti.db.database import init_db
from py_cti.db.mitre_db import init_db as init_mitre_db

__version__ = pkg_version("py-cti")

logger = logging.getLogger("uvicorn.error")

app = FastAPI(title="Tom Magic", description="OpenCTI RAG Query Interface", version=__version__)
app.state.version = __version__

app.mount("/static", StaticFiles(directory="web/static"), name="static")
app.include_router(router)


@app.on_event("startup")
async def startup():
    init_db()
    init_mitre_db()
    logger.info("Tom Magic v%s started", __version__)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("py_cti.main:app", host=settings.app_host, port=settings.app_port, reload=settings.app_debug)

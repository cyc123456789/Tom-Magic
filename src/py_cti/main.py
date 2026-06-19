from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from py_cti.api.routes import router
from py_cti.config import settings
from py_cti.db.database import init_db

app = FastAPI(title="Tom Magic", description="OpenCTI RAG Query Interface", version="0.1.0")

app.mount("/static", StaticFiles(directory="web/static"), name="static")
app.include_router(router)


@app.on_event("startup")
async def startup():
    init_db()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("py_cti.main:app", host=settings.app_host, port=settings.app_port, reload=settings.app_debug)

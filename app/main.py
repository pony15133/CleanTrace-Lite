from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.config import settings
from app.database import init_db
from app.routers import api, dashboard


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title=settings.app_name, lifespan=lifespan)
app.include_router(dashboard.router)
app.include_router(api.router)


@app.get("/health")
def health():
    return {"status": "ok", "app": settings.app_name}

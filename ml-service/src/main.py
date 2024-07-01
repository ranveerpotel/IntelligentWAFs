"""ML inference service for the WAAP system (LDE + Bot Detector)."""

import logging
import os
import sys
from contextlib import asynccontextmanager

import redis.asyncio as aioredis
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from prometheus_fastapi_instrumentator import Instrumentator

sys.path.insert(0, os.path.dirname(__file__))

from config import settings
from models.lde import LogicalDetectionEngine
from models.bot_detector import BotDetector
from api.routes import router

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format='{"ts":"%(asctime)s","level":"%(levelname)s","name":"%(name)s","msg":"%(message)s"}',
)
logger = logging.getLogger("ml-service")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Loading ML models...")
    app.state.lde = LogicalDetectionEngine(
        model_dir=settings.model_dir,
        max_seq_len=settings.max_seq_len,
        shap_enabled=settings.shap_enabled,
    )
    app.state.bot_detector = BotDetector(model_dir=settings.model_dir)
    app.state.redis = aioredis.from_url(settings.redis_url, decode_responses=True)
    logger.info("ML service ready")
    yield
    await app.state.redis.aclose()
    logger.info("ML service shutdown")


app = FastAPI(
    title="WAAP ML Service",
    description="Logical Detection Engine and Bot Detector inference API",
    version="1.0.0",
    lifespan=lifespan,
)

Instrumentator().instrument(app).expose(app, endpoint="/metrics")

app.include_router(router)


@app.get("/health")
async def health():
    lde = app.state.lde
    redis_ok = False
    try:
        await app.state.redis.ping()
        redis_ok = True
    except Exception:
        pass

    return JSONResponse({
        "status": "healthy" if lde.is_ready() else "degraded",
        "models": {
            "transformer": lde.transformer is not None,
            "xgboost": lde.xgb_model is not None,
            "bot_detector": app.state.bot_detector.model is not None,
        },
        "redis": redis_ok,
    })


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=settings.port, log_level=settings.log_level.lower())

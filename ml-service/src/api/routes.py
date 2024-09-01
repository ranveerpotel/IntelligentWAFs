import logging
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from .schemas import (
    DetectionRequest, DetectionResponse,
    BotScoreRequest, BotScoreResponse,
    ModelStatus,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1")


@router.post("/detect", response_model=DetectionResponse)
async def detect(req: DetectionRequest, request: Request):
    lde = request.app.state.lde
    try:
        result = lde.predict(
            request_id=req.request_id,
            method=req.method,
            uri=req.uri,
            headers=req.headers,
            body_b64=req.body_b64,
            client_features=req.client_features.model_dump(),
        )
        return DetectionResponse(**result)
    except Exception as e:
        logger.error(f"Detection error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="inference_error")


@router.post("/bot-score", response_model=BotScoreResponse)
async def bot_score(req: BotScoreRequest, request: Request):
    bot_detector = request.app.state.bot_detector
    try:
        result = bot_detector.score(
            session_id=req.session_id,
            request_sequence=req.request_sequence,
            fingerprint_hash=req.fingerprint_hash,
        )
        return BotScoreResponse(**result)
    except Exception as e:
        logger.error(f"Bot score error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="inference_error")


@router.get("/models/status", response_model=ModelStatus)
async def model_status(request: Request):
    lde = request.app.state.lde
    bot_detector = request.app.state.bot_detector
    return ModelStatus(
        transformer_loaded=lde.transformer is not None,
        xgb_loaded=lde.xgb_model is not None,
        bot_detector_loaded=bot_detector.model is not None,
        device=str(lde.device),
        ready=lde.is_ready(),
    )

from typing import Any, Optional
from pydantic import BaseModel, Field


class ClientFeatures(BaseModel):
    ip: str = ""
    session_id: str = ""
    request_rate_1m: float = 0
    request_rate_5m: float = 0
    request_rate_15m: float = 0
    session_age_s: float = 0
    geo_risk_score: float = 0
    asn_reputation: float = 0
    is_tor_exit: bool = False
    inter_request_std: float = 0
    request_burst: float = 0
    auth_failure_rate: float = 0
    unique_endpoints_1h: int = 0
    bot_score: float = 0
    referer_consistency: float = 1.0
    request_count: int = 0
    error_rate: float = 0


class DetectionRequest(BaseModel):
    request_id: str
    method: str
    uri: str
    headers: dict[str, str] = Field(default_factory=dict)
    body_b64: str = ""
    client_features: ClientFeatures = Field(default_factory=ClientFeatures)


class SHAPFeature(BaseModel):
    feature: str
    value: float
    contribution: float


class DetectionResponse(BaseModel):
    request_id: str
    risk_score: float
    confidence: float
    attack_class: str
    attack_probability: dict[str, float]
    shap_features: list[SHAPFeature] = []
    inference_ms: float


class BotScoreRequest(BaseModel):
    session_id: str
    request_sequence: list[dict[str, Any]] = Field(default_factory=list)
    fingerprint_hash: str = ""


class BotScoreResponse(BaseModel):
    bot_probability: float
    session_id: str
    inference_ms: float
    method: str


class ModelStatus(BaseModel):
    transformer_loaded: bool
    xgb_loaded: bool
    bot_detector_loaded: bool
    device: str
    ready: bool

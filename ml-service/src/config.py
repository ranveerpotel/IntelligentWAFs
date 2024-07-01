from pydantic_settings import BaseSettings
from pathlib import Path


class Settings(BaseSettings):
    redis_url: str = "redis://redis:6379"
    model_dir: Path = Path("/models")
    transformer_model: str = "waap-transformer-v1"
    xgb_model: str = "waap-xgb-v1.json"
    log_level: str = "INFO"
    port: int = 8000
    # Inference fallback: use rule-based scoring when models aren't loaded
    rule_based_fallback: bool = True
    # SHAP explanations enabled (adds ~2ms per inference)
    shap_enabled: bool = True
    # Transformer max input token length
    max_seq_len: int = 512

    class Config:
        env_file = ".env"


settings = Settings()

from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    redis_url: str = "redis://redis:6379"
    nvd_api_key: Optional[str] = None
    taxii_server_url: Optional[str] = None
    taxii_username: Optional[str] = None
    taxii_password: Optional[str] = None
    taxii_collection_ids: str = ""  # comma-separated
    cve_severity_min: float = 7.0
    rule_service_url: str = "http://proxy:8080"
    log_level: str = "INFO"
    port: int = 8001

    @property
    def taxii_collection_id_list(self) -> list[str]:
        return [c.strip() for c in self.taxii_collection_ids.split(',') if c.strip()]

    class Config:
        env_file = ".env"


settings = Settings()

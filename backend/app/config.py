"""Central configuration for ScamShield AI.
 
Every setting comes from environment variables (or the .env file in the
project root). All members read settings through get_settings(); nobody
should call os.getenv() directly in their own modules.
"""
from functools import lru_cache
from pathlib import Path
from typing import List
 
from pydantic_settings import BaseSettings, SettingsConfigDict
 
# backend/app/config.py -> parents[2] is the project root (ScamShield-AI/)
BASE_DIR = Path(__file__).resolve().parents[2]
FRONTEND_DIR = BASE_DIR / "frontend"
 
 
class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )
 
    # General
    app_name: str = "ScamShield AI"
    environment: str = "development"
    debug: bool = False
    log_level: str = "INFO"
 
    # Database
    database_url: str = f"sqlite:///{(BASE_DIR / 'scamshield.db').as_posix()}"
 
    # CORS (comma-separated string; see cors_origins property)
    allowed_origins: str = (
        "http://localhost:8000,http://127.0.0.1:8000,"
        "http://localhost:5500,http://127.0.0.1:5500"
    )
 
    # Input limits and protection
    max_url_length: int = 2048
    max_message_length: int = 5000
    rate_limit_per_minute: int = 30
    store_message_content: bool = False
 
    # Pipeline behaviour
    use_stubs: bool = False
    external_timeout_seconds: float = 8.0
    pipeline_step_timeout_seconds: float = 20.0
    max_embedded_urls: int = 3
 
    # Member 2: threat intelligence
    virustotal_api_key: str = ""
    urlhaus_enabled: bool = False
    urlhaus_auth_key: str = ""
    cache_ttl_seconds: int = 3600
 
    # Member 3: AI explanation provider
    llm_provider: str = "none"
    llm_api_key: str = ""
    llm_model: str = ""
    llm_base_url: str = ""
    llm_timeout_seconds: float = 15.0
 
    # History
    history_default_limit: int = 20
    history_max_limit: int = 100
 
    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]
 
 
@lru_cache
def get_settings() -> Settings:
    """Return one cached Settings object for the whole process."""
    return Settings()
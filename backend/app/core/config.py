from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List


class Settings(BaseSettings):
    app_env: str = "development"
    app_name: str = "SOCProof"
    app_secret_key: str = "dev-local-secret-change-me"
    database_url: str = "sqlite:///./socproof.db"
    cors_origins: str = "http://localhost:5173"
    attack_snapshot_path: str = "./data/references/attack_snapshot_v20_1.json"
    max_upload_bytes: int = 2_000_000
    max_jsonl_records: int = 500
    max_json_depth: int = 32
    raw_event_retention_days: int = 30

    model_provider: str = "mock"  # mock | openai_compatible
    model_base_url: str = ""
    model_api_key: str = ""
    model_name: str = "mock-soc-analyst-v1"
    model_revision: str = ""
    model_timeout_seconds: int = 60
    model_max_retries: int = 2
    model_temperature: float = 0.0
    model_max_output_tokens: int = 2048

    attack_domain: str = "enterprise-attack"
    attack_version: str = "20.1"

    auth_enabled: bool = False
    session_cookie_secure: bool = False
    session_ttl_minutes: int = 480

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(ROOT / ".env", ROOT / "backend" / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: str = "development"
    database_url: str = "postgresql+psycopg://sentinel:sentinel@127.0.0.1:5432/sentinel"
    data_dir: Path = ROOT / "data"
    sentinel_bind_host: str = "127.0.0.1"
    sentinel_bind_port: int = 8000
    sentinel_session_hours: int = 12
    sentinel_cors_origins: str = "http://127.0.0.1:5173,http://localhost:5173"
    sentinel_admin_username: str = ""
    sentinel_admin_password: str = ""
    sentinel_audit_key: str = ""
    sentinel_report_key: str = ""
    sentinel_baseline_key: str = ""
    sentinel_fingerprint_key: str = ""
    sentinel_ollama_url: str = "http://127.0.0.1:11434"
    sentinel_ollama_model: str = "llama3.2"
    sentinel_sandbox_vm: str = "sentinel-analysis"
    sentinel_max_upload_mb: int = 50
    sentinel_synthetic_only: bool = True
    sentinel_worker: str = "local"
    sentinel_fixture_port: int = 8765

    @property
    def bind_host(self) -> str:
        return self.sentinel_bind_host

    @property
    def bind_port(self) -> int:
        return self.sentinel_bind_port

    @property
    def session_hours(self) -> int:
        return self.sentinel_session_hours

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.sentinel_cors_origins.split(",") if item.strip()]

    @property
    def admin_username(self) -> str:
        return self.sentinel_admin_username

    @property
    def admin_password(self) -> str:
        return self.sentinel_admin_password

    @property
    def ollama_url(self) -> str:
        return self.sentinel_ollama_url

    @property
    def ollama_model(self) -> str:
        return self.sentinel_ollama_model

    @property
    def sandbox_vm(self) -> str:
        return self.sentinel_sandbox_vm

    @property
    def max_upload_bytes(self) -> int:
        return self.sentinel_max_upload_mb * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings() -> Settings:
    get_settings.cache_clear()
    return get_settings()

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    database_url: str = "sqlite:///./data/central-ti.db"
    cors_origins: list[str] = []
    token_hours: int = Field(default=8, ge=1, le=24)
    stale_minutes: int = Field(default=15, ge=1)
    poll_seconds: int = Field(default=300, ge=10)
    cpu_threshold: float = Field(default=90, ge=0, le=100)
    memory_threshold: float = Field(default=90, ge=0, le=100)
    disk_threshold: float = Field(default=90, ge=0, le=100)
    toner_threshold: float = Field(default=15, ge=0, le=100)
    cloudflare_api_token: str = ""
    unifi_base_url: str = ""
    unifi_api_key: str = ""
    unifi_site_id: str = ""
    integration_ca_file: str = ""
    google_service_account_file: str = ""
    google_delegated_admin: str = ""
    google_customer: str = "my_customer"
    ad_host: str = ""
    ad_port: int = 636
    ad_bind_dn: str = ""
    ad_password: str = ""
    ad_base_dn: str = ""
    printer_snmp_community: str = ""
    remote_support_url_template: str = ""

    @field_validator("unifi_base_url", "remote_support_url_template")
    @classmethod
    def https_only(cls, value: str) -> str:
        from urllib.parse import urlsplit

        if value:
            url = urlsplit(value)
            if url.scheme != "https" or not url.hostname or url.username or url.password:
                raise ValueError("Use uma URL HTTPS sem credenciais embutidas")
        return value.rstrip("/")

    @field_validator("remote_support_url_template")
    @classmethod
    def remote_placeholder(cls, value: str) -> str:
        if value and "{device_id}" not in value:
            raise ValueError("A URL do portal deve conter {device_id}")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()

"""Configuration management for the Intelligence Collection Agent."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_prefix="INTELLIGENCE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Agent 1: Intelligence Collection Agent"
    app_version: str = "1.0.0"
    log_level: str = "INFO"

    # Database (SQLite local default; reads INTELLIGENCE_DATABASE_URL or Neon's DATABASE_URL)
    database_url: str = Field(
        default="sqlite:///./data/intelligence.db",
        validation_alias=AliasChoices("database_url", "INTELLIGENCE_DATABASE_URL", "DATABASE_URL"),
    )

    # Optional API authentication token for public deployments (protects POST routes)
    api_auth_token: str | None = None

    # Source endpoints
    kev_feed_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    otx_api_url: str = "https://otx.alienvault.com/api/v1/pulses/subscribed"

    # API credentials (NVD works without a key at slower rate; OTX requires a free key)
    nvd_api_key: str | None = None
    otx_api_key: str | None = None

    # Scheduling (minutes)
    enable_scheduler: bool = True
    kev_interval_minutes: int = Field(default=60, ge=1)
    nvd_interval_minutes: int = Field(default=30, ge=1)
    epss_interval_minutes: int = Field(default=360, ge=5)
    otx_interval_minutes: int = Field(default=15, ge=1)

    # Incremental polling bounds
    nvd_initial_lookback_hours: int = Field(default=24, ge=1, le=2880)
    nvd_max_results_per_run: int = Field(default=500, ge=1, le=5000)
    epss_batch_size: int = Field(default=100, ge=1, le=200)
    epss_use_bulk_csv: bool = True
    epss_bulk_csv_url: str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    epss_max_cves_per_run: int = Field(default=50_000, ge=100, le=300_000)
    otx_max_pages_per_run: int = Field(default=5, ge=1, le=50)

    # HTTP resilience & rate limits
    http_timeout_seconds: float = Field(default=30.0, gt=0.0)
    max_retries: int = Field(default=3, ge=0, le=10)
    user_agent: str = "ProactiveCyberFramework-IntelligenceAgent/1.0"

    # Unstructured RSS / Substack / News / Social OSINT feeds
    rss_feeds: list[str] = Field(default_factory=list)
    rss_interval_minutes: int = Field(default=30, ge=1)
    rss_max_entries_per_feed: int = Field(default=20, ge=1, le=200)
    rss_enable_llm_extraction: bool = False

    # Dynamic OSINT Watcher (0-LLM scheduled search across trusted news, GitHub PoCs, Reddit, Mastodon)
    dynamic_watch_queries: list[str] = Field(
        default_factory=lambda: ["ransomware", "zero-day"]
    )
    dynamic_osint_interval_minutes: int = Field(default=60, ge=5)
    dynamic_osint_max_priority_cves: int = Field(default=3, ge=0, le=20)
    dynamic_osint_results_per_query: int = Field(default=5, ge=1, le=10)
    dynamic_osint_max_age_days: int = Field(default=30, ge=1, le=365)
    dynamic_osint_trusted_only: bool = True
    dynamic_osint_min_reputation: float = Field(default=0.65, ge=0.0, le=1.0)

    # Budget-capped background Auto-Investigation (protects OpenRouter credits)
    auto_investigate_enabled: bool = True
    auto_investigate_interval_minutes: int = Field(default=120, ge=5)
    auto_investigate_max_per_day: int = Field(default=3, ge=0, le=50)
    auto_investigate_max_tokens_per_day: int = Field(default=40_000, ge=1000, le=1_000_000)
    auto_investigate_max_steps: int = Field(default=3, ge=1, le=10)
    auto_investigate_max_tool_calls: int = Field(default=4, ge=1, le=15)

    # OpenRouter / OpenAI-compatible LLM & Agent settings
    llm_base_url: str = "https://openrouter.ai/api/v1"
    llm_api_key: str | None = None
    llm_model: str = "qwen/qwen3.5-9b"
    llm_temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    llm_max_tokens: int = Field(default=1200, ge=128, le=8192)
    llm_min_interval_seconds: float = Field(default=0.5, ge=0.0)
    llm_site_url: str | None = None
    llm_app_title: str = "ProactiveCyberFramework-Agent1"

    # Investigation Agent guardrails
    agent_max_steps: int = Field(default=6, ge=1, le=15)
    agent_max_tool_calls: int = Field(default=8, ge=1, le=25)
    agent_webpage_max_chars: int = Field(default=8000, ge=500, le=30000)
    agent_webpage_max_bytes: int = Field(default=1_500_000, ge=10_000, le=10_000_000)

    # Agent 2: Threat Correlation & External Activity Forecasting
    activity_enabled: bool = True
    activity_interval_minutes: int = Field(default=360, ge=15)
    activity_cron_min_interval_minutes: int = Field(default=360, ge=15)
    activity_default_lookback_days: int = Field(default=90, ge=14, le=365)
    activity_max_graph_nodes: int = Field(default=2500, ge=100, le=20000)
    activity_max_graph_edges: int = Field(default=5000, ge=100, le=50000)
    activity_max_clusters: int = Field(default=100, ge=10, le=1000)
    activity_max_forecasts_per_run: int = Field(default=500, ge=10, le=5000)
    activity_brief_cache_hours: int = Field(default=24, ge=1, le=168)
    activity_edge_decay_half_life_days: float = Field(default=21.0, gt=0.0, le=365.0)
    activity_enable_ioc_nodes: bool = True
    activity_max_iocs_per_record: int = Field(default=6, ge=0, le=30)
    activity_surge_z_threshold: float = Field(default=2.0, gt=0.0, le=10.0)
    activity_surge_velocity_threshold: float = Field(default=2.2, gt=1.0, le=20.0)
    activity_surge_score_threshold: float = Field(default=0.52, ge=0.0, le=1.0)
    activity_overdispersion: float = Field(default=0.08, ge=0.0, le=2.0)

    # Agent 3: Vulnerability Exploitation Forecasting
    vuln_forecast_enabled: bool = True
    vuln_forecast_interval_minutes: int = Field(default=360, ge=15)
    vuln_forecast_cron_min_interval_minutes: int = Field(default=360, ge=15)
    vuln_forecast_max_cves: int = Field(default=2000, ge=50, le=50000)

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_database_url(cls, value: Any) -> str:
        raw = str(value or "sqlite:///./data/intelligence.db").strip()
        if raw.startswith("postgres://"):
            return "postgresql+psycopg://" + raw.removeprefix("postgres://")
        if raw.startswith("postgresql://"):
            return "postgresql+psycopg://" + raw.removeprefix("postgresql://")
        return raw

    @field_validator("rss_feeds", "dynamic_watch_queries", mode="before")
    @classmethod
    def _parse_string_list(cls, value: Any) -> list[str]:
        if value is None or value == "":
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        return []

    def ensure_sqlite_dir(self) -> None:
        """Create parent directory if using a local file-based SQLite URL."""
        prefix = "sqlite:///"
        if self.database_url.startswith(prefix) and ":memory:" not in self.database_url:
            db_path = Path(self.database_url.removeprefix(prefix))
            db_path.parent.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    settings = Settings()
    settings.ensure_sqlite_dir()
    return settings

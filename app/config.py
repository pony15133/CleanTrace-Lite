from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CLEANTRACE_")

    app_name: str = "CleanTrace Lite"
    database_url: str = "sqlite:///./cleansetrace.db"
    fetch_timeout_seconds: float = 15.0
    max_body_chars: int = 500_000


settings = Settings()

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]
ENV_FILE = REPO_ROOT / ".env"


class Settings(BaseSettings):
    """Application settings loaded from environment variables or root .env."""

    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Marma: API Security Testing Framework"
    database_url: str = ""
    fernet_key: str = ""
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Optional AI explanation & fix-patch settings (free local Ollama by default)
    ai_provider: str = "ollama"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_explain_model: str = "llama3.1:8b"
    # Optional code-tuned model (e.g. "qwen2.5-coder:7b"); falls back to ollama_explain_model.
    ollama_fix_model: str = ""
    ollama_explain_timeout_s: float = 240.0
    ollama_fix_timeout_s: float = 300.0
    anthropic_api_key: str = ""
    anthropic_explain_model: str = "claude-3-5-sonnet-latest"
    anthropic_fix_model: str = "claude-3-5-sonnet-latest"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


settings = Settings()

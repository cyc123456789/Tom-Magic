from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    opencti_url: str = "http://localhost:8080"
    opencti_token: str = ""

    lmstudio_base_url: str = "http://192.168.5.233:1234/v1"
    lmstudio_model: str = "local-model"
    lmstudio_embed_model: str = "local-embed-model"

    chroma_persist_dir: str = "./data/chroma"

    # optional GitHub token to raise API rate limits for MITRE updates
    github_token: str = ""

    app_host: str = "0.0.0.0"
    app_port: int = 8000
    app_debug: bool = True


settings = Settings()

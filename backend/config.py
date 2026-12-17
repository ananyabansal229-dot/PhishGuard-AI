
import os
from pathlib import Path

from dotenv import load_dotenv

# Load environment variables from the project root
ROOT_DIR = Path(__file__).resolve().parent.parent

load_dotenv(ROOT_DIR / ".env")


class Settings:
    APP_NAME: str = os.getenv("APP_NAME", "PhishGuard AI")

    APP_VERSION: str = os.getenv("APP_VERSION", "1.0.0")

    DEBUG: bool = os.getenv("DEBUG", "false").lower() == "true"

    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "sqlite:///./phishguard.db"
    )

    FRONTEND_ORIGINS: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "FRONTEND_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if origin.strip()
    ]

    GOOGLE_SAFE_BROWSING_API_KEY: str = os.getenv(
        "GOOGLE_SAFE_BROWSING_API_KEY", ""
    )


settings = Settings()

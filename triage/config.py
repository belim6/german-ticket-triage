"""Settings, read from environment variables."""

import os
import sys
from dataclasses import dataclass
from pathlib import Path

ROLLOUT_STAGES = ("shadow", "pilot", "production", "demo")
LLM_PROVIDERS = ("", "openai", "anthropic")
MIN_KEY_LENGTH = 16


def default_db_path() -> str:
    if sys.platform == "darwin":
        return str(Path.home() / "Library/Application Support/TicketTriage/audit.sqlite3")
    return "./data/audit.sqlite3"


@dataclass(frozen=True)
class Config:
    api_key: str
    db_path: str = ":memory:"
    # Uncalibrated starting value for the shadow stage. The benchmark did not measure thresholds.
    confidence_threshold: float = 0.65
    rollout_stage: str = "shadow"
    public_demo: bool = False
    llm_provider: str = ""
    llm_model: str = ""
    llm_api_key: str = ""
    llm_base_url: str = ""
    llm_timeout_s: float = 20.0

    def __post_init__(self):
        if len(self.api_key) < MIN_KEY_LENGTH:
            raise ValueError(f"TRIAGE_API_KEY must be set and have at least {MIN_KEY_LENGTH} characters")
        if not 0.0 <= self.confidence_threshold <= 1.0:
            raise ValueError("CONFIDENCE_THRESHOLD must be between 0 and 1")
        if self.rollout_stage not in ROLLOUT_STAGES:
            raise ValueError(f"TRIAGE_ROLLOUT_STAGE must be one of {', '.join(ROLLOUT_STAGES)}")
        if self.public_demo and self.rollout_stage != "demo":
            raise ValueError("TRIAGE_PUBLIC_DEMO=1 is only allowed when TRIAGE_ROLLOUT_STAGE=demo")
        if self.llm_provider not in LLM_PROVIDERS:
            raise ValueError("TRIAGE_LLM_PROVIDER must be empty, 'openai' or 'anthropic'")
        if self.llm_provider and not (self.llm_model and self.llm_api_key):
            raise ValueError("TRIAGE_LLM_PROVIDER also needs TRIAGE_LLM_MODEL and TRIAGE_LLM_API_KEY")

    @classmethod
    def from_env(cls, env=None, **overrides) -> "Config":
        env = os.environ if env is None else env
        values = {
            "api_key": env.get("TRIAGE_API_KEY", ""),
            "db_path": env.get("TRIAGE_DB_PATH") or default_db_path(),
            "confidence_threshold": float(env.get("CONFIDENCE_THRESHOLD") or 0.65),
            "rollout_stage": env.get("TRIAGE_ROLLOUT_STAGE") or "shadow",
            "public_demo": str(env.get("TRIAGE_PUBLIC_DEMO", "")).strip().lower() in ("1", "true", "yes"),
            "llm_provider": env.get("TRIAGE_LLM_PROVIDER", ""),
            "llm_model": env.get("TRIAGE_LLM_MODEL", ""),
            "llm_api_key": env.get("TRIAGE_LLM_API_KEY", ""),
            "llm_base_url": env.get("TRIAGE_LLM_BASE_URL", ""),
        }
        values.update(overrides)
        return cls(**values)

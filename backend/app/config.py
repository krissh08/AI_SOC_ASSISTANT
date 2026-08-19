"""Legacy config compatibility module forwarding to app.core.config.settings."""
from app.core.config import settings, Settings

__all__ = ["settings", "Settings"]

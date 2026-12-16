"""Configuration via environment variables and a config file."""
import os
import json
from pathlib import Path

CONFIG_PATH = Path(os.environ.get("RT_CONFIG", Path.home() / ".config" / "redteam" / "config.json"))


def load() -> dict:
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text())
        except Exception:
            pass
    return {}


CONF = load()


def get(key: str, default=None):
    """Env vars take precedence over the config file."""
    env = "RT_" + key.upper()
    if env in os.environ:
        return os.environ[env]
    return CONF.get(key, default)

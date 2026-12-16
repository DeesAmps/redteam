"""LLM backends.

Default backend: the local `pi` CLI in print mode (no API key needed on this
machine, uses the configured provider/model).

Alternative: any OpenAI-compatible endpoint via
  RT_LLM_BACKEND=openai
  RT_OPENAI_BASE_URL=https://api.openai.com/v1   (or any compatible server)
  RT_OPENAI_API_KEY=sk-...
  RT_LLM_MODEL=gpt-4o-mini
"""
import json
import os
import re
import shutil
import subprocess

import requests

from ..core import config

DEFAULT_SYSTEM = (
    "You are an expert offensive-security operator assisting an authorized "
    "red team engagement. Be precise, terse, and practical. When asked, "
    "respond with strict JSON only."
)


class LLMError(RuntimeError):
    pass


def _backend() -> str:
    return (config.get("llm_backend") or "pi").lower()


def _model() -> str | None:
    return config.get("llm_model") or None


class PiBackend:
    """Uses `pi -p --no-session` (print mode, prompt on stdin)."""

    name = "pi-cli"

    def __init__(self):
        if not shutil.which("pi"):
            raise LLMError("`pi` CLI not found on PATH")

    def ask(self, prompt: str, system: str = DEFAULT_SYSTEM,
            timeout: int = 300) -> str:
        cmd = ["pi", "-p", "--no-session", "--system-prompt", system]
        model = _model()
        if model:
            cmd += ["--model", model]
        try:
            r = subprocess.run(cmd, input=prompt, capture_output=True,
                               text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise LLMError(f"pi timed out after {timeout}s")
        if r.returncode != 0:
            raise LLMError(f"pi exited {r.returncode}: {r.stderr.strip()[:500]}")
        return r.stdout.strip()


class OpenAIBackend:
    """Any OpenAI-compatible /v1/chat/completions endpoint."""

    name = "openai-compatible"

    def __init__(self):
        self.base = (config.get("openai_base_url")
                     or "https://api.openai.com/v1").rstrip("/")
        self.key = config.get("openai_api_key") or os.environ.get("OPENAI_API_KEY")
        if not self.key:
            raise LLMError("set RT_OPENAI_API_KEY (or OPENAI_API_KEY)")

    def ask(self, prompt: str, system: str = DEFAULT_SYSTEM,
            timeout: int = 120) -> str:
        model = _model() or "gpt-4o-mini"
        r = requests.post(
            f"{self.base}/chat/completions",
            headers={"Authorization": f"Bearer {self.key}"},
            json={"model": model,
                  "messages": [{"role": "system", "content": system},
                               {"role": "user", "content": prompt}]},
            timeout=timeout,
        )
        if r.status_code != 200:
            raise LLMError(f"LLM API {r.status_code}: {r.text[:300]}")
        return r.json()["choices"][0]["message"]["content"].strip()


def get_backend():
    kind = _backend()
    if kind == "openai":
        return OpenAIBackend()
    return PiBackend()


def ask(prompt: str, system: str = DEFAULT_SYSTEM) -> str:
    return get_backend().ask(prompt, system=system)


def extract_json(text: str) -> dict | list | None:
    """Pull the first JSON object/array out of an LLM response."""
    text = text.strip()
    # strip markdown fences
    m = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if m:
        text = m.group(1).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    # fallback: find first balanced {..} or [..]
    for open_c, close_c in (("{", "}"), ("[", "]")):
        start = text.find(open_c)
        if start == -1:
            continue
        depth = 0
        for i in range(start, len(text)):
            if text[i] == open_c:
                depth += 1
            elif text[i] == close_c:
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start:i + 1])
                    except json.JSONDecodeError:
                        break
    return None

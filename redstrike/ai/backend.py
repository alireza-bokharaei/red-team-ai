"""Local / offline LLM backends.

RedStrike can drive a model that runs **on your own machine**, with no cloud
dependency:

    ollama serve                      # http://localhost:11434
    ollama pull qwen2.5:14b           # or llama3.1, mistral, whatever fits

    llama.cpp:  ./server -m model.gguf -c 8192 --port 8080
    LM Studio:  start the local server on :1234
    vLLM:       python -m vllm.entrypoints.openai.api_server --port 8000

All of them speak (a subset of) the OpenAI chat-completions API, so one client
covers them. This module adds:

  * automatic discovery of running local endpoints;
  * a truthful capability probe (is a model actually loaded?);
  * a deterministic, dependency-free analyst used when no model is available,
    so the framework never needs the network to produce a report.
"""
from __future__ import annotations

import json
import socket
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

from ..config import AIConfig


# (name, base_url, default_model, health_path)
LOCAL_BACKENDS = [
    ("ollama", "http://127.0.0.1:11434/v1", "qwen2.5:14b", "/api/tags"),
    ("llama.cpp", "http://127.0.0.1:8080/v1", "local-model", "/v1/models"),
    ("lmstudio", "http://127.0.0.1:1234/v1", "local-model", "/v1/models"),
    ("vllm", "http://127.0.0.1:8000/v1", "local-model", "/v1/models"),
    ("text-generation-webui", "http://127.0.0.1:5000/v1", "local-model", "/v1/models"),
    ("localai", "http://127.0.0.1:8080/v1", "local-model", "/v1/models"),
]


@dataclass
class Backend:
    name: str
    base_url: str
    model: str
    reachable: bool = False
    models: List[str] = field(default_factory=list)
    error: str = ""

    def describe(self) -> str:
        if not self.reachable:
            return f"{self.name}: unreachable ({self.error or 'no response'})"
        return f"{self.name}: {self.base_url} models={', '.join(self.models[:4]) or 'none loaded'}"


def _port_open(url: str, timeout: float = 0.35) -> bool:
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def probe(url: str, health_path: str, timeout: float = 1.5) -> Optional[List[str]]:
    """Return the list of model ids if the endpoint answers, else None."""
    base = url.rstrip("/")
    if base.endswith("/v1"):
        root = base[: -len("/v1")]
    else:
        root = base
    for candidate in (root + health_path, base + "/models"):
        try:
            response = requests.get(candidate, timeout=timeout)
            if response.status_code >= 400:
                continue
            payload = response.json()
        except Exception:
            continue
        if isinstance(payload, dict):
            if "models" in payload and isinstance(payload["models"], list):   # ollama /api/tags
                return [m.get("name", "") for m in payload["models"] if m.get("name")]
            if "data" in payload and isinstance(payload["data"], list):       # openai /v1/models
                return [m.get("id", "") for m in payload["data"] if m.get("id")]
    return None


def discover(timeout: float = 1.2) -> List[Backend]:
    """Find local LLM servers that are actually running."""
    found: List[Backend] = []
    for name, url, default_model, health in LOCAL_BACKENDS:
        if not _port_open(url):
            continue
        models = probe(url, health, timeout=timeout)
        found.append(
            Backend(
                name=name,
                base_url=url,
                model=(models[0] if models else default_model),
                reachable=models is not None,
                models=models or [],
                error="" if models is not None else "port open but API did not answer",
            )
        )
    return found


def resolve(config: AIConfig) -> Optional[Backend]:
    """Decide which backend to use, honouring explicit config first."""
    if config.base_url:
        probed = probe(config.base_url, "/v1/models", timeout=2.0)
        models = probed or []
        return Backend(
            name="configured",
            base_url=config.base_url,
            model=config.model or (models[0] if models else "local-model"),
            reachable=probed is not None,
            models=models,
            error="" if probed is not None else "configured endpoint did not answer",
        )
    for backend in discover():
        if backend.reachable:
            return backend
    return None


# --------------------------------------------------------------------------- #
#  Chat completion (works with any OpenAI-compatible server)
# --------------------------------------------------------------------------- #
def chat(
    base_url: str,
    model: str,
    messages: List[Dict[str, str]],
    *,
    api_key: str = "",
    temperature: float = 0.2,
    max_tokens: int = 1800,
    json_mode: bool = True,
    timeout: int = 180,
) -> str:
    url = base_url.rstrip("/") + "/chat/completions"
    payload: Dict[str, Any] = {
        "model": model,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "messages": messages,
    }
    if json_mode:
        payload["response_format"] = {"type": "json_object"}

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    response = requests.post(url, headers=headers, json=payload, timeout=timeout)

    # Some local servers reject response_format / max_tokens naming — retry plain.
    if response.status_code >= 400:
        payload.pop("response_format", None)
        response = requests.post(url, headers=headers, json=payload, timeout=timeout)
    response.raise_for_status()
    data = response.json()
    return data["choices"][0]["message"]["content"]


def parse_json(text: str) -> Dict[str, Any]:
    text = (text or "").strip()
    if text.startswith("```"):
        block = text.split("```")[1]
        text = block[4:] if block.lower().startswith("json") else block
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                pass
    return {}

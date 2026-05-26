import os
import json
from typing import Optional
from dataclasses import dataclass, field


@dataclass
class LLMConfig:
    provider: str = "openai"
    model: str = "gpt-4"
    api_key: str = ""
    api_base: str = ""
    temperature: float = 0.2
    max_tokens: int = 4096
    timeout: int = 60


class LLMRouter:
    def __init__(self, config: dict = None):
        self.config = config or {}
        self._clients = {}

    def _get_config(self, role: str = "reasoning") -> LLMConfig:
        cfg = LLMConfig()
        role_config = self.config.get("llm", {}).get(role, {})
        default = self.config.get("llm", {}).get("default", {})
        merge = {**default, **role_config}
        for key, val in merge.items():
            if hasattr(cfg, key):
                setattr(cfg, key, val)
        cfg.api_key = cfg.api_key or os.environ.get(f"{cfg.provider.upper()}_API_KEY", "")
        return cfg

    def _call_openai(self, cfg: LLMConfig, messages: list, tools: list = None) -> tuple:
        try:
            from openai import OpenAI
        except ImportError:
            raise ImportError("openai package required. pip install openai")
        kwargs = {"api_key": cfg.api_key, "timeout": cfg.timeout}
        if cfg.api_base:
            kwargs["base_url"] = cfg.api_base
        client = OpenAI(**kwargs)
        params = {
            "model": cfg.model,
            "messages": messages,
            "temperature": cfg.temperature,
            "max_tokens": cfg.max_tokens,
        }
        if tools:
            params["tools"] = tools
        resp = client.chat.completions.create(**params)
        msg = resp.choices[0].message
        return msg.content or "", msg.tool_calls or []

    def _call_anthropic(self, cfg: LLMConfig, messages: list, tools: list = None) -> tuple:
        try:
            from anthropic import Anthropic
        except ImportError:
            raise ImportError("anthropic package required. pip install anthropic")
        client = Anthropic(api_key=cfg.api_key, timeout=cfg.timeout)
        system = ""
        conv = []
        for m in messages:
            if m["role"] == "system":
                system = m["content"]
            else:
                conv.append({"role": m["role"], "content": m["content"]})
        params = {
            "model": cfg.model,
            "messages": conv,
            "max_tokens": cfg.max_tokens,
            "temperature": cfg.temperature,
        }
        if system:
            params["system"] = system
        if tools:
            params["tools"] = [
                {"name": t["function"]["name"], "description": t["function"].get("description", ""),
                 "input_schema": t["function"].get("parameters", {})}
                for t in tools
            ]
        resp = client.messages.create(**params)
        content = ""
        tool_calls = []
        for block in resp.content:
            if block.type == "text":
                content += block.text
            elif block.type == "tool_use":
                tool_calls.append({
                    "id": block.id,
                    "function": {"name": block.name, "arguments": json.dumps(block.input)},
                })
        return content, tool_calls

    def _call_ollama(self, cfg: LLMConfig, messages: list, tools: list = None) -> tuple:
        import requests
        base = cfg.api_base or "http://localhost:11434"
        payload = {
            "model": cfg.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": cfg.temperature},
        }
        if tools:
            payload["tools"] = [
                {"type": "function", "function": t["function"]} for t in tools
            ]
        resp = requests.post(f"{base}/api/chat", json=payload, timeout=cfg.timeout)
        data = resp.json()
        msg = data.get("message", {})
        content = msg.get("content", "")
        raw_tools = msg.get("tool_calls", [])
        tool_calls = []
        for tc in raw_tools:
            fn = tc.get("function", {})
            tool_calls.append({
                "id": tc.get("id", ""),
                "function": {"name": fn.get("name", ""), "arguments": json.dumps(fn.get("arguments", {}))},
            })
        return content, tool_calls

    def _call_vllm(self, cfg: LLMConfig, messages: list, tools: list = None) -> tuple:
        return self._call_openai(cfg, messages, tools)

    def chat(self, messages: list, role: str = "reasoning", tools: list = None) -> tuple:
        cfg = self._get_config(role)
        provider = cfg.provider.lower()
        if provider == "openai":
            return self._call_openai(cfg, messages, tools)
        elif provider == "anthropic":
            return self._call_anthropic(cfg, messages, tools)
        elif provider == "ollama":
            return self._call_ollama(cfg, messages, tools)
        elif provider == "vllm":
            return self._call_vllm(cfg, messages, tools)
        else:
            raise ValueError(f"Unsupported LLM provider: {provider}")

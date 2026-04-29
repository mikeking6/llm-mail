"""
兼容OpenAI的聊天补全API的通用分析器.

此提供程序默认读取 `OPENAI_COMPAT_*` 环境变量，
并对历史键名保留兼容回退能力.
"""

import json
import re
import time
from typing import Optional

from .base import BaseLLMAnalyzer
from .config import get_config_value
from .prompts import SYSTEM_PROMPT, build_analysis_prompt
from ..models import EmailInput, LLMResult, RiskLevel


class OpenAICompatibleAnalyzer(BaseLLMAnalyzer):
    """OpenAI兼容端点的分析器实现."""

    provider = "openai_compatible"
    DEFAULT_BASE_URL = "https://api.openai.com/v1"
    DEFAULT_MODEL = "gpt-4o-mini"
    DEFAULT_USER_AGENT = "claude-cli/2.0.76 (external, cli)"

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        self.api_key = (
            api_key
            or get_config_value("OPENAI_COMPAT_API_KEY")
            or get_config_value("DASHSCOPE_API_KEY")
        )
        self.model = (
            model
            or get_config_value("OPENAI_COMPAT_MODEL")
            or get_config_value("QWEN_MODEL", self.DEFAULT_MODEL)
        )
        self.base_url = (
            get_config_value("OPENAI_COMPAT_BASE_URL")
            or get_config_value("QWEN_BASE_URL", self.DEFAULT_BASE_URL)
        )
        self.user_agent = (
            get_config_value("OPENAI_COMPAT_USER_AGENT")
            or get_config_value("QWEN_USER_AGENT", self.DEFAULT_USER_AGENT)
            or self.DEFAULT_USER_AGENT
        )
        self.extra_headers = self._build_headers()
        self._client = None
        self._verified = False
        self._verify_error = None

        if self.api_key:
            self._verify_api_key()
        else:
            self._verify_error = "OPENAI_COMPAT_API_KEY / DASHSCOPE_API_KEY is not configured"

    def _verify_api_key(self) -> bool:
        try:
            from openai import OpenAI

            client = OpenAI(
                api_key=self.api_key,
                base_url=self.base_url,
                timeout=10.0,
                default_headers=self.extra_headers,
            )

            client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": "hi"}],
                max_tokens=5,
            )

            self._verified = True
            self._verify_error = None
            self._client = client
            return True
        except Exception as exc:
            self._verified = False
            self._client = None

            error_msg = str(exc)
            lowered = error_msg.lower()
            if "401" in error_msg or "unauthorized" in lowered or "invalid" in lowered:
                self._verify_error = "invalid API key"
            elif "403" in error_msg or "forbidden" in lowered:
                self._verify_error = "API key permission denied"
            elif "404" in error_msg:
                self._verify_error = f"model not found: {self.model}"
            elif "timeout" in lowered or "timed out" in lowered:
                self._verify_error = "request timed out"
            elif "connection" in lowered:
                self._verify_error = "network connection failed"
            else:
                self._verify_error = f"verification failed: {error_msg[:100]}"

            return False

    def _build_headers(self) -> dict:
        headers = {}

        if self.user_agent:
            headers["User-Agent"] = self.user_agent

        raw_extra_headers = (
            get_config_value("OPENAI_COMPAT_EXTRA_HEADERS", "")
            or get_config_value("QWEN_EXTRA_HEADERS", "")
        )
        if raw_extra_headers:
            try:
                parsed_headers = json.loads(raw_extra_headers)
                if isinstance(parsed_headers, dict):
                    for key, value in parsed_headers.items():
                        if key and value is not None:
                            headers[str(key)] = str(value)
            except Exception:
                # 忽略格式错误的额外头部信息，以保持启动的稳健性.
                pass

        return headers

    @property
    def client(self):
        return self._client

    def is_available(self) -> bool:
        return self._verified and self._client is not None

    def get_status(self) -> dict:
        return {
            "available": self.is_available(),
            "api_key_configured": bool(self.api_key),
            "verified": self._verified,
            "error": self._verify_error,
            "model": self.model,
            "provider": self.provider,
            "base_url": self.base_url,
            "headers_configured": bool(self.extra_headers),
            "user_agent": self.extra_headers.get("User-Agent"),
        }

    def analyze(self, email: EmailInput) -> LLMResult:
        start_time = time.time()

        if not self.is_available():
            return LLMResult(
                provider=self.provider,
                model=self.model,
                risk_score=0,
                risk_level=RiskLevel.LOW,
                analysis="",
                error=self._verify_error or "OpenAI-compatible provider is unavailable",
            )

        try:
            user_prompt = build_analysis_prompt(email)

            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                max_tokens=1024,
                temperature=0.3,
            )

            response_text = response.choices[0].message.content
            tokens_used = response.usage.total_tokens if response.usage else 0
            latency_ms = int((time.time() - start_time) * 1000)

            result = self._parse_response(response_text)
            result.provider = self.provider
            result.model = self.model
            result.tokens_used = tokens_used
            result.latency_ms = latency_ms
            return result
        except json.JSONDecodeError as exc:
            return LLMResult(
                provider=self.provider,
                model=self.model,
                risk_score=0,
                risk_level=RiskLevel.LOW,
                analysis="",
                error=f"JSON parse failed: {exc}",
                latency_ms=int((time.time() - start_time) * 1000),
            )
        except Exception as exc:
            return LLMResult(
                provider=self.provider,
                model=self.model,
                risk_score=0,
                risk_level=RiskLevel.LOW,
                analysis="",
                error=f"API request failed: {exc}",
                latency_ms=int((time.time() - start_time) * 1000),
            )

    def _parse_response(self, response_text: str) -> LLMResult:
        clean_text = response_text.strip()
        if clean_text.startswith("```"):
            clean_text = re.sub(r"^```(?:json)?\s*\n?", "", clean_text)
            clean_text = re.sub(r"\n?```\s*$", "", clean_text)

        data = self._extract_json_payload(clean_text)
        if data is None:
            raise json.JSONDecodeError("JSON object not found", response_text, 0)

        risk_level = self._parse_risk_level(data.get("risk_level", "low"))

        return LLMResult(
            provider=self.provider,
            model=self.model,
            risk_score=int(data.get("risk_score", 0)),
            risk_level=risk_level,
            analysis=data.get("analysis", ""),
            phishing_types=data.get("phishing_types", []),
            reasons=data.get("reasons", []),
            confidence=float(data.get("confidence", 0.0)),
        )

    @staticmethod
    def _extract_json_payload(text: str) -> Optional[dict]:
        """从混合模型输出中提取第一个有效的JSON对象."""
        if not text:
            return None

        fallback_payload = None

        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and OpenAICompatibleAnalyzer._is_likely_llm_payload(parsed):
                return parsed
            if isinstance(parsed, dict):
                fallback_payload = parsed
        except Exception:
            pass

        decoder = json.JSONDecoder()
        for index, char in enumerate(text):
            if char != "{":
                continue
            try:
                candidate, _end = decoder.raw_decode(text[index:])
                if isinstance(candidate, dict) and OpenAICompatibleAnalyzer._is_likely_llm_payload(candidate):
                    return candidate
                if isinstance(candidate, dict) and fallback_payload is None:
                    fallback_payload = candidate
            except Exception:
                continue

        return fallback_payload

    @staticmethod
    def _is_likely_llm_payload(payload: dict) -> bool:
        expected_keys = {"risk_score", "risk_level", "analysis", "reasons", "phishing_types", "confidence"}
        return any(key in payload for key in expected_keys)

    @staticmethod
    def _parse_risk_level(risk_level_str: str) -> RiskLevel:
        value = str(risk_level_str).lower()
        if value == "high":
            return RiskLevel.HIGH
        if value == "medium":
            return RiskLevel.MEDIUM
        return RiskLevel.LOW


# 现有导入的向后兼容别名.
QwenAnalyzer = OpenAICompatibleAnalyzer

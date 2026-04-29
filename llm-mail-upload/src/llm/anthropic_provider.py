"""
基于 Anthropic 原生 SDK 的 Claude 分析器。
"""
import json
import re
import time
from typing import Optional

from .base import BaseLLMAnalyzer
from .config import get_config_value
from .prompts import SYSTEM_PROMPT, build_analysis_prompt
from ..models import EmailInput, LLMResult, RiskLevel


class ClaudeAnalyzer(BaseLLMAnalyzer):
    """模型分析器。"""

    provider = "anthropic"
    DEFAULT_MODEL = "claude-3-5-haiku-latest"
    DEFAULT_BASE_URL = ""

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        self.api_key = api_key or get_config_value("ANTHROPIC_API_KEY")
        self.model = model or get_config_value("CLAUDE_MODEL", self.DEFAULT_MODEL)
        self.base_url = get_config_value("CLAUDE_BASE_URL", self.DEFAULT_BASE_URL) or self.DEFAULT_BASE_URL
        self._client = None
        self._status_error = None if self.api_key else "ANTHROPIC_API_KEY is not configured"

    @property
    def client(self):
        if self._client is None and self.api_key:
            try:
                import anthropic

                kwargs = {"api_key": self.api_key}
                if self.base_url:
                    kwargs["base_url"] = self.base_url
                self._client = anthropic.Anthropic(**kwargs)
                self._status_error = None
            except ImportError:
                self._status_error = "anthropic package is not installed"
                raise
            except Exception as exc:
                self._status_error = f"client init failed: {exc}"
                raise
        return self._client

    def is_available(self) -> bool:
        if not self.api_key:
            self._status_error = "ANTHROPIC_API_KEY is not configured"
            return False

        try:
            return self.client is not None
        except Exception:
            return False

    def get_status(self) -> dict:
        return {
            "available": self.is_available(),
            "api_key_configured": bool(self.api_key),
            "verified": self._client is not None,
            "error": self._status_error,
            "model": self.model,
            "provider": self.provider,
            "base_url": self.base_url,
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
                error=self._status_error or "Claude is unavailable",
            )

        try:
            user_prompt = build_analysis_prompt(email)
            response = self.client.messages.create(
                model=self.model,
                max_tokens=1024,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": user_prompt}],
            )

            response_text = response.content[0].text
            tokens_used = response.usage.input_tokens + response.usage.output_tokens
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
        data = self._extract_json_payload(response_text)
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
        """从模型混合输出中提取第一个有效的 JSON 对象。"""
        if not text:
            return None

        clean_text = text.strip()
        if clean_text.startswith("```"):
            clean_text = re.sub(r"^```(?:json)?\s*\n?", "", clean_text)
            clean_text = re.sub(r"\n?```\s*$", "", clean_text)

        fallback_payload = None

        try:
            parsed = json.loads(clean_text)
            if isinstance(parsed, dict) and ClaudeAnalyzer._is_likely_llm_payload(parsed):
                return parsed
            if isinstance(parsed, dict):
                fallback_payload = parsed
        except Exception:
            pass

        decoder = json.JSONDecoder()
        for index, char in enumerate(clean_text):
            if char != "{":
                continue
            try:
                candidate, _end = decoder.raw_decode(clean_text[index:])
                if isinstance(candidate, dict) and ClaudeAnalyzer._is_likely_llm_payload(candidate):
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

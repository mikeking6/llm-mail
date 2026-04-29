"""
根据配置创建 LLM 分析器的工厂辅助函数。
"""
from typing import Dict, List, Type

from .base import BaseLLMAnalyzer
from .anthropic_provider import ClaudeAnalyzer
from .config import get_llm_provider
from .openai_compatible_provider import OpenAICompatibleAnalyzer


PROVIDER_MAP: Dict[str, Type[BaseLLMAnalyzer]] = {
    "qwen": OpenAICompatibleAnalyzer,
    "dashscope": OpenAICompatibleAnalyzer,
    "openai_compatible": OpenAICompatibleAnalyzer,
    "claude": ClaudeAnalyzer,
    "anthropic": ClaudeAnalyzer,
}


def list_supported_providers() -> List[str]:
    """返回应用对外支持的提供商名称。"""
    return ["openai_compatible", "claude"]


def create_llm_analyzer(provider: str | None = None) -> BaseLLMAnalyzer:
    """创建当前配置对应的分析器实例。"""
    provider_name = (provider or get_llm_provider()).strip().lower()
    analyzer_cls = PROVIDER_MAP.get(provider_name)

    if analyzer_cls is None:
        supported = ", ".join(list_supported_providers())
        raise ValueError(f"Unsupported LLM provider: {provider_name}. Supported providers: {supported}")

    return analyzer_cls()

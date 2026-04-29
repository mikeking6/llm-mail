"""
base.py - LLM 分析器抽象基类
"""
from abc import ABC, abstractmethod
from typing import Optional
from ..models import EmailInput, LLMResult


class BaseLLMAnalyzer(ABC):
    """大语言模型分析器抽象基类"""

    provider: str = "base"
    model: str = "unknown"

    @abstractmethod
    def analyze(self, email: EmailInput) -> LLMResult:
        """
        使用 LLM 分析邮件

        Args:
            email: 邮件输入对象

        Returns:
            LLMResult: LLM 分析结果
        """
        pass

    @abstractmethod
    def is_available(self) -> bool:
        """
        检查 LLM 服务是否可用

        Returns:
            bool: 是否可用
        """
        pass

    def get_provider_info(self) -> dict:
        """获取提供商信息"""
        return {
            "provider": self.provider,
            "model": self.model,
            "available": self.is_available()
        }

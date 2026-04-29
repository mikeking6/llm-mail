"""
base.py - 解析器基类
"""
from abc import ABC, abstractmethod
from typing import Union
from ..models import ParsedEmail


class BaseEmailParser(ABC):
    """邮件解析器抽象基类"""

    @abstractmethod
    def parse(self, raw_input: Union[str, bytes]) -> ParsedEmail:
        """
        解析邮件内容

        Args:
            raw_input: 原始邮件内容（文本或字节）

        Returns:
            ParsedEmail: 解析后的邮件对象
        """
        pass

    @abstractmethod
    def can_parse(self, raw_input: Union[str, bytes]) -> bool:
        """
        检查是否能解析给定输入

        Args:
            raw_input: 原始输入

        Returns:
            bool: 是否可以解析
        """
        pass
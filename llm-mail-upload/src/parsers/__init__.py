"""
邮件解析器模块
"""
from .text_parser import TextEmailParser
from .eml_parser import EmlParser

__all__ = ['TextEmailParser', 'EmlParser']
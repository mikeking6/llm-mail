"""
text_parser.py - 纯文本邮件解析器
"""
import re
from typing import List, Optional
from datetime import datetime

from .base import BaseEmailParser
from ..models import ParsedEmail, EmailAddress, Link


class TextEmailParser(BaseEmailParser):
    """纯文本邮件解析器"""

    # 邮件头部正则模式
    HEADER_PATTERNS = {
        'from': re.compile(r'^From:\s*(?:"?([^"<]*)"?\s*)?<?([^>\s]+)>?', re.IGNORECASE | re.MULTILINE),
        'reply_to': re.compile(r'^Reply-To:\s*(?:"?([^"<]*)"?\s*)?<?([^>\s]+)>?', re.IGNORECASE | re.MULTILINE),
        'to': re.compile(r'^To:\s*(.+)$', re.IGNORECASE | re.MULTILINE),
        'cc': re.compile(r'^Cc:\s*(.+)$', re.IGNORECASE | re.MULTILINE),
        'subject': re.compile(r'^Subject:\s*(.+)$', re.IGNORECASE | re.MULTILINE),
        'date': re.compile(r'^Date:\s*(.+)$', re.IGNORECASE | re.MULTILINE),
    }

    # URL 提取模式
    URL_PATTERN = re.compile(r'https?://[^\s<>"\')\]，。、]+', re.IGNORECASE)

    # HTML 链接模式
    HTML_LINK_PATTERN = re.compile(
        r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>([^<]*)</a>',
        re.IGNORECASE
    )

    def can_parse(self, raw_input) -> bool:
        """文本解析器可处理任何字符串"""
        return isinstance(raw_input, str)

    def parse(self, raw_text: str) -> ParsedEmail:
        """解析纯文本邮件"""
        parsed = ParsedEmail()

        # 分离头部和正文
        header_section, body_section = self._split_header_body(raw_text)

        # 解析头部字段
        parsed.from_addr = self._parse_address(header_section, 'from') or EmailAddress()
        parsed.reply_to = self._parse_address(header_section, 'reply_to')
        parsed.to = self._parse_address_list(header_section, 'to')
        parsed.cc = self._parse_address_list(header_section, 'cc')
        parsed.subject = self._parse_single_field(header_section, 'subject')
        parsed.date = self._parse_date(header_section)

        # 正文
        parsed.body_text = body_section.strip()

        # 检测 HTML 正文
        if '<html' in body_section.lower() or '<body' in body_section.lower():
            parsed.body_html = body_section

        # 提取链接
        parsed.links = self._extract_links(raw_text)

        # 保存原始头部
        parsed.headers = self._extract_raw_headers(header_section)

        return parsed

    def _split_header_body(self, raw_text: str) -> tuple:
        """分离邮件头部和正文"""
        # 用空行分隔
        parts = raw_text.split('\n\n', 1)
        header = parts[0] if parts else ""
        body = parts[1] if len(parts) > 1 else raw_text
        return header, body

    def _parse_address(self, header_section: str, field: str) -> Optional[EmailAddress]:
        """解析单个邮件地址"""
        pattern = self.HEADER_PATTERNS.get(field)
        if not pattern:
            return None

        match = pattern.search(header_section)
        if match:
            groups = match.groups()
            if len(groups) >= 2 and groups[1]:
                return EmailAddress(
                    name=(groups[0] or "").strip().strip('"'),
                    address=groups[1].strip()
                )
            elif groups[0]:
                return EmailAddress(address=groups[0].strip())

        return None

    def _parse_address_list(self, header_section: str, field: str) -> List[str]:
        """解析地址列表"""
        pattern = self.HEADER_PATTERNS.get(field)
        if not pattern:
            return []

        match = pattern.search(header_section)
        if match:
            return [addr.strip() for addr in match.group(1).split(',')]
        return []

    def _parse_single_field(self, header_section: str, field: str) -> str:
        """解析单个头部字段"""
        pattern = self.HEADER_PATTERNS.get(field)
        if not pattern:
            return ""

        match = pattern.search(header_section)
        return match.group(1).strip() if match else ""

    def _parse_date(self, header_section: str) -> Optional[datetime]:
        """解析日期字段"""
        date_str = self._parse_single_field(header_section, 'date')
        if not date_str:
            return None

        # 尝试多种日期格式
        date_formats = [
            '%a, %d %b %Y %H:%M:%S %z',
            '%a, %d %b %Y %H:%M:%S',
            '%d %b %Y %H:%M:%S %z',
            '%Y-%m-%dT%H:%M:%S%z',
            '%Y-%m-%d %H:%M:%S',
        ]

        for fmt in date_formats:
            try:
                return datetime.strptime(date_str.strip(), fmt)
            except ValueError:
                continue

        return None

    def _extract_links(self, text: str) -> List[Link]:
        """提取所有链接"""
        links = []

        # 提取 HTML 链接
        for match in self.HTML_LINK_PATTERN.finditer(text):
            url = match.group(1)
            links.append(Link(
                url=url,
                text=match.group(2) or url,
                position=match.start()
            ))

        # 提取纯文本 URL
        for match in self.URL_PATTERN.finditer(text):
            url = match.group()
            links.append(Link(
                url=url,
                text=url,
                position=match.start()
            ))

        return links

    def _extract_raw_headers(self, header_section: str) -> dict:
        """提取原始头部字典"""
        headers = {}
        current_key = None
        current_value = []

        for line in header_section.split('\n'):
            if ':' in line and not line.startswith((' ', '\t')):
                # 保存上一个头部
                if current_key:
                    headers[current_key] = ' '.join(current_value).strip()
                # 解析新头部
                key, value = line.split(':', 1)
                current_key = key.strip()
                current_value = [value.strip()]
            elif current_key and line.startswith((' ', '\t')):
                # 续行
                current_value.append(line.strip())

        # 保存最后一个头部
        if current_key:
            headers[current_key] = ' '.join(current_value).strip()

        return headers

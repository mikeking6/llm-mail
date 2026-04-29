"""
eml_parser.py - .eml 文件解析器
"""
import email
from email import policy
from email.message import EmailMessage
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path
import re
from typing import Union, List, Optional

from .base import BaseEmailParser
from ..models import ParsedEmail, EmailAddress, Link, Attachment


class EmlParser(BaseEmailParser):
    """.eml 文件解析器"""

    # URL 提取模式
    URL_PATTERN = re.compile(r'https?://[^\s<>"\')\]，。、]+', re.IGNORECASE)
    HTML_LINK_PATTERN = re.compile(
        r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>([^<]*)</a>',
        re.IGNORECASE
    )

    def can_parse(self, raw_input: Union[str, bytes]) -> bool:
        """检查是否为 .eml 格式"""
        if isinstance(raw_input, bytes):
            return True
        if isinstance(raw_input, str):
            # 检查是否有标准邮件头部特征
            return raw_input.strip().startswith(('From:', 'Received:', 'MIME-Version:'))
        return False

    def parse(self, raw_input: Union[str, bytes]) -> ParsedEmail:
        """解析 .eml 文件内容"""
        # 解析邮件
        if isinstance(raw_input, bytes):
            msg = email.message_from_bytes(raw_input, policy=policy.default)
        else:
            msg = email.message_from_string(raw_input, policy=policy.default)

        parsed = ParsedEmail()

        # 解析发件人
        parsed.from_addr = self._parse_address_header(msg.get('From', ''))

        # 解析回复地址
        reply_to = msg.get('Reply-To', '')
        if reply_to:
            parsed.reply_to = self._parse_address_header(reply_to)

        # 解析收件人
        parsed.to = self._parse_address_list(msg.get('To', ''))
        parsed.cc = self._parse_address_list(msg.get('Cc', ''))

        # 主题
        parsed.subject = str(msg.get('Subject', ''))

        # 日期
        date_header = msg.get('Date')
        if date_header:
            try:
                parsed.date = parsedate_to_datetime(date_header)
            except Exception:
                pass

        # 提取正文
        parsed.body_text, parsed.body_html = self._extract_body(msg)

        # 提取附件
        parsed.attachments = self._extract_attachments(msg)

        # 保存重要头部
        parsed.headers = {
            'Message-ID': msg.get('Message-ID', ''),
            'X-Mailer': msg.get('X-Mailer', ''),
            'Received': msg.get('Received', ''),
            'Authentication-Results': ' | '.join(msg.get_all('Authentication-Results', [])),
            'ARC-Authentication-Results': ' | '.join(msg.get_all('ARC-Authentication-Results', [])),
            'Received-SPF': ' | '.join(msg.get_all('Received-SPF', [])),
            'Return-Path': msg.get('Return-Path', ''),
        }

        # 提取链接
        full_text = f"{parsed.subject}\n{parsed.body_text}\n{parsed.body_html}"
        parsed.links = self._extract_links(full_text)

        return parsed

    def _parse_address_header(self, header_value: str) -> EmailAddress:
        """解析地址头部"""
        if not header_value:
            return EmailAddress()

        name, addr = parseaddr(header_value)
        return EmailAddress(name=name, address=addr)

    def _parse_address_list(self, header_value: str) -> List[str]:
        """解析地址列表"""
        if not header_value:
            return []

        # 简单按逗号分割
        addresses = []
        for part in header_value.split(','):
            part = part.strip()
            if part:
                addresses.append(part)
        return addresses

    def _extract_body(self, msg: EmailMessage) -> tuple:
        """提取邮件正文（文本和 HTML）"""
        text_body = ""
        html_body = ""

        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get('Content-Disposition', ''))

                # 跳过附件
                if 'attachment' in content_disposition:
                    continue

                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        # 尝试解码
                        charset = part.get_content_charset() or 'utf-8'
                        try:
                            decoded = payload.decode(charset)
                        except (UnicodeDecodeError, LookupError):
                            decoded = payload.decode('utf-8', errors='ignore')

                        if content_type == 'text/plain' and not text_body:
                            text_body = decoded
                        elif content_type == 'text/html' and not html_body:
                            html_body = decoded
                except Exception:
                    continue
        else:
            # 非 multipart 邮件
            content_type = msg.get_content_type()
            try:
                payload = msg.get_payload(decode=True)
                if payload:
                    charset = msg.get_content_charset() or 'utf-8'
                    try:
                        decoded = payload.decode(charset)
                    except (UnicodeDecodeError, LookupError):
                        decoded = payload.decode('utf-8', errors='ignore')

                    if content_type == 'text/plain':
                        text_body = decoded
                    elif content_type == 'text/html':
                        html_body = decoded
                        # 从 HTML 提取纯文本
                        text_body = self._html_to_text(decoded)
            except Exception:
                pass

        # 如果只有 HTML，提取纯文本
        if html_body and not text_body:
            text_body = self._html_to_text(html_body)

        return text_body, html_body

    def _html_to_text(self, html: str) -> str:
        """简易 HTML 转纯文本"""
        # 移除 script 和 style
        text = re.sub(r'<script[^>]*>.*?</script>', '', html, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<style[^>]*>.*?</style>', '', text, flags=re.DOTALL | re.IGNORECASE)
        # 移除 HTML 标签
        text = re.sub(r'<[^>]+>', ' ', text)
        # 处理 HTML 实体
        text = text.replace('&nbsp;', ' ').replace('&amp;', '&')
        text = text.replace('&lt;', '<').replace('&gt;', '>')
        # 清理空白
        text = re.sub(r'\s+', ' ', text)
        return text.strip()

    def _extract_attachments(self, msg: EmailMessage) -> List[Attachment]:
        """提取附件信息"""
        attachments = []

        if msg.is_multipart():
            for part in msg.walk():
                content_disposition = str(part.get('Content-Disposition', ''))

                if 'attachment' in content_disposition:
                    filename = part.get_filename() or 'unknown'
                    content_type = part.get_content_type()

                    try:
                        payload = part.get_payload(decode=True)
                        size = len(payload) if payload else 0
                    except Exception:
                        size = 0

                    attachments.append(Attachment(
                        filename=filename,
                        content_type=content_type,
                        size=size
                    ))

        return attachments

    def _extract_links(self, text: str) -> List[Link]:
        """提取所有链接"""
        links = []

        # HTML 链接
        for match in self.HTML_LINK_PATTERN.finditer(text):
            url = match.group(1)
            if url.startswith('http'):
                links.append(Link(
                    url=url,
                    text=match.group(2) or url,
                    position=match.start()
                ))

        # 纯文本 URL
        for match in self.URL_PATTERN.finditer(text):
            url = match.group()
            links.append(Link(
                url=url,
                text=url,
                position=match.start()
            ))

        return links

    @classmethod
    def from_file(cls, file_path: Union[str, Path]) -> ParsedEmail:
        """从文件路径解析 .eml 文件"""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"文件不存在: {file_path}")

        with open(path, 'rb') as f:
            content = f.read()

        parser = cls()
        return parser.parse(content)

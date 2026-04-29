"""
imap_connector.py - IMAP 邮箱连接器
"""
import email
from email import policy
from email.message import EmailMessage
from email.utils import parseaddr, parsedate_to_datetime
from typing import List, Dict, Optional, Generator
from dataclasses import dataclass
from datetime import datetime
import re


@dataclass
class IMAPEmail:
    """IMAP 邮件数据"""
    uid: int
    subject: str
    from_addr: str
    from_name: str
    to_addr: str
    date: Optional[datetime]
    body_text: str
    body_html: str
    raw_content: bytes
    folder: str


class IMAPConnector:
    """IMAP 邮箱连接器"""

    # 常用邮箱的 IMAP 服务器配置
    KNOWN_SERVERS = {
        "gmail.com": ("imap.gmail.com", 993),
        "outlook.com": ("outlook.office365.com", 993),
        "hotmail.com": ("outlook.office365.com", 993),
        "qq.com": ("imap.qq.com", 993),
        "163.com": ("imap.163.com", 993),
        "126.com": ("imap.126.com", 993),
        "sina.com": ("imap.sina.com", 993),
        "yahoo.com": ("imap.mail.yahoo.com", 993),
    }

    def __init__(
            self,
            host: str = None,
            port: int = 993,
            username: str = None,
            password: str = None,
            use_ssl: bool = True
    ):
        """
        初始化 IMAP 连接器

        Args:
            host: IMAP 服务器地址（可自动检测）
            port: 端口号
            username: 用户名/邮箱地址
            password: 密码/授权码
            use_ssl: 是否使用 SSL
        """
        self.username = username
        self.password = password
        self.use_ssl = use_ssl
        self.client = None

        # 自动检测服务器
        if host:
            self.host = host
            self.port = port
        elif username:
            self.host, self.port = self._detect_server(username)
        else:
            self.host = None
            self.port = port

    def _detect_server(self, email_addr: str) -> tuple:
        """根据邮箱地址自动检测服务器"""
        if '@' in email_addr:
            domain = email_addr.split('@')[1].lower()
            if domain in self.KNOWN_SERVERS:
                return self.KNOWN_SERVERS[domain]
        return (None, 993)

    def connect(self) -> bool:
        """
        连接到 IMAP 服务器

        Returns:
            bool: 是否连接成功
        """
        try:
            from imapclient import IMAPClient

            if not self.host:
                raise ValueError("未指定 IMAP 服务器地址")

            self.client = IMAPClient(self.host, port=self.port, ssl=self.use_ssl)
            self.client.login(self.username, self.password)

            return True

        except Exception as e:
            print(f"连接失败: {e}")
            return False

    def disconnect(self):
        """断开连接"""
        if self.client:
            try:
                self.client.logout()
            except Exception:
                pass
            self.client = None

    def list_folders(self) -> List[str]:
        """
        列出所有邮件文件夹

        Returns:
            List[str]: 文件夹名称列表
        """
        if not self.client:
            return []

        try:
            folders = self.client.list_folders()
            return [f[2] for f in folders]
        except Exception as e:
            print(f"获取文件夹列表失败: {e}")
            return []

    def get_email_count(self, folder: str = "INBOX") -> int:
        """
        获取文件夹中的邮件数量

        Args:
            folder: 文件夹名称

        Returns:
            int: 邮件数量
        """
        if not self.client:
            return 0

        try:
            self.client.select_folder(folder, readonly=True)
            return self.client.search(['ALL']).__len__()
        except Exception as e:
            print(f"获取邮件数量失败: {e}")
            return 0

    def fetch_emails(
            self,
            folder: str = "INBOX",
            limit: int = 10,
            unread_only: bool = False,
            since_date: Optional[datetime] = None
    ) -> Generator[IMAPEmail, None, None]:
        """
        获取邮件列表

        Args:
            folder: 文件夹名称
            limit: 获取数量限制
            unread_only: 是否只获取未读邮件
            since_date: 只获取此日期之后的邮件

        Yields:
            IMAPEmail: 邮件对象
        """
        if not self.client:
            return

        try:
            self.client.select_folder(folder, readonly=True)

            # 构建搜索条件
            criteria = []
            if unread_only:
                criteria.append('UNSEEN')
            if since_date:
                criteria.append(['SINCE', since_date])
            if not criteria:
                criteria = ['ALL']

            # 搜索邮件
            uids = self.client.search(criteria)

            # 限制数量（取最新的）
            if limit and len(uids) > limit:
                uids = uids[-limit:]

            # 获取邮件
            if uids:
                messages = self.client.fetch(uids, ['RFC822'])

                for uid, data in messages.items():
                    try:
                        raw_content = data[b'RFC822']
                        email_obj = self._parse_email(raw_content, uid, folder)
                        if email_obj:
                            yield email_obj
                    except Exception as e:
                        print(f"解析邮件 {uid} 失败: {e}")
                        continue

        except Exception as e:
            print(f"获取邮件失败: {e}")

    def fetch_email_by_uid(self, uid: int, folder: str = "INBOX") -> Optional[IMAPEmail]:
        """
        根据 UID 获取单封邮件

        Args:
            uid: 邮件 UID
            folder: 文件夹名称

        Returns:
            IMAPEmail: 邮件对象
        """
        if not self.client:
            return None

        try:
            self.client.select_folder(folder, readonly=True)
            messages = self.client.fetch([uid], ['RFC822'])

            if uid in messages:
                raw_content = messages[uid][b'RFC822']
                return self._parse_email(raw_content, uid, folder)

            return None

        except Exception as e:
            print(f"获取邮件失败: {e}")
            return None

    def _parse_email(self, raw_content: bytes, uid: int, folder: str) -> Optional[IMAPEmail]:
        """解析邮件内容"""
        try:
            msg = email.message_from_bytes(raw_content, policy=policy.default)

            # 解析发件人
            from_header = msg.get('From', '')
            from_name, from_addr = parseaddr(from_header)

            # 解析收件人
            to_header = msg.get('To', '')

            # 解析主题
            subject = str(msg.get('Subject', ''))

            # 解析日期
            date = None
            date_header = msg.get('Date')
            if date_header:
                try:
                    date = parsedate_to_datetime(date_header)
                except Exception:
                    pass

            # 解析正文
            body_text, body_html = self._extract_body(msg)

            return IMAPEmail(
                uid=uid,
                subject=subject,
                from_addr=from_addr,
                from_name=from_name,
                to_addr=to_header,
                date=date,
                body_text=body_text,
                body_html=body_html,
                raw_content=raw_content,
                folder=folder
            )

        except Exception as e:
            print(f"解析邮件内容失败: {e}")
            return None

    def _extract_body(self, msg: EmailMessage) -> tuple:
        """提取邮件正文"""
        text_body = ""
        html_body = ""

        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get('Content-Disposition', ''))

                if 'attachment' in content_disposition:
                    continue

                try:
                    payload = part.get_payload(decode=True)
                    if payload:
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
            except Exception:
                pass

        # 如果只有 HTML，提取纯文本
        if html_body and not text_body:
            text_body = self._html_to_text(html_body)

        return text_body, html_body

    def _html_to_text(self, html: str) -> str:
        """HTML 转纯文本"""
        text = re.sub(r'<script[^>]*>.*?</script>', '', html, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<style[^>]*>.*?</style>', '', text, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<[^>]+>', ' ', text)
        text = text.replace('&nbsp;', ' ').replace('&amp;', '&')
        text = text.replace('&lt;', '<').replace('&gt;', '>')
        text = re.sub(r'\s+', ' ', text)
        return text.strip()

    def __enter__(self):
        """上下文管理器入口"""
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """上下文管理器退出"""
        self.disconnect()
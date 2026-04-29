"""
builtin_rules.py - 内置检测规则
"""
import re
from collections import Counter
from typing import Dict, List
from urllib.parse import urlparse

from .base import BaseRule
from ..models import EmailInput, RuleResult, Severity


def normalize_hostname(url: str) -> str:
    """标准化域名，避免端口、大小写和 IDN 影响判断。"""
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").strip().rstrip('.').lower()
    if not hostname:
        return ""

    try:
        return hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return hostname


def is_same_or_subdomain(domain: str, candidates: List[str]) -> bool:
    """判断域名是否与白名单域名一致或为其子域名。"""
    return any(domain == item or domain.endswith("." + item) for item in candidates)


def get_header_value(headers: Dict[str, str], *names: str) -> str:
    """按不区分大小写的方式获取头部值。"""
    if not headers:
        return ""

    lowered = {str(key).lower(): str(value) for key, value in headers.items()}
    values = [lowered.get(name.lower(), "") for name in names]
    return " | ".join(value for value in values if value)


def filename_extension(filename: str) -> str:
    """获取文件名扩展名。"""
    match = re.search(r'(\.[^.]+)$', filename.lower())
    return match.group(1) if match else ""


class UrgencyLanguageRule(BaseRule):
    """规则1: 紧急诱导语言检测"""

    rule_id = "R001_urgency"
    rule_name = "紧急诱导语言检测"
    severity = Severity.HIGH
    max_score = 20

    PATTERNS = [
        (r'\burgent\b', 'urgent'),
        (r'\bimmediately\b', 'immediately'),
        (r'\baction required\b', 'action required'),
        (r'\bact now\b', 'act now'),
        (r'\bexpire[sd]?\b', 'expire'),
        (r'\bsuspend(?:ed)?\b', 'suspend'),
        (r'\bterminat(?:e|ed|ion)\b', 'terminate'),
        (r'\bverify (?:your |now|immediately)', 'verify'),
        (r'\bconfirm (?:your |now|immediately)', 'confirm'),
        (r'\bwithin \d+ (?:hour|day|minute)', 'time_limit'),
        (r'\blast (?:warning|notice|chance)\b', 'last_warning'),
        (r'\bfinal notice\b', 'final_notice'),
        (r'\bunauthorized (?:access|activity)', 'unauthorized'),
        (r'\b(?:立即|马上|紧急|尽快|限时|过期|失效|冻结|封禁|异常)\b', 'chinese_urgency'),
        (r'[!！]{2,}', 'multiple_exclamation'),
    ]

    def check(self, email: EmailInput) -> RuleResult:
        text = f"{email.parsed.subject} {email.parsed.body_text}".lower()
        evidence = []
        matched_types = set()

        for pattern, label in self.PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                matched_types.add(label)
                for m in matches[:2]:
                    match_text = m if isinstance(m, str) else str(m)
                    if match_text and match_text not in evidence:
                        evidence.append(match_text)

        triggered = len(matched_types) >= 1
        score = len(matched_types) * 6

        return self._create_result(
            triggered=triggered,
            score=score,
            evidence=evidence[:5],
            description=f"发现{len(matched_types)}类紧急诱导表达" if triggered else "未发现紧急诱导语言"
        )


class SuspiciousLinkRule(BaseRule):
    """规则2: 可疑链接检测"""

    rule_id = "R002_suspicious_link"
    rule_name = "可疑链接检测"
    severity = Severity.HIGH
    max_score = 25

    BRAND_DOMAINS = {
        'amazon': ['amazon.com', 'amazon.co.uk', 'amazon.cn', 'amazonses.com'],
        'paypal': ['paypal.com', 'paypal.me'],
        'apple': ['apple.com', 'icloud.com'],
        'microsoft': ['microsoft.com', 'outlook.com', 'live.com', 'office.com'],
        'google': ['google.com', 'gmail.com', 'googleapis.com'],
        'facebook': ['facebook.com', 'fb.com', 'meta.com'],
        'netflix': ['netflix.com'],
        'dhl': ['dhl.com'],
        'fedex': ['fedex.com'],
    }

    SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', '.click', '.link', '.info',
                       '.online', '.site']

    def check(self, email: EmailInput) -> RuleResult:
        evidence = []
        total_risk = 0
        inspected_urls = set()

        for link in email.parsed.links:
            url = link.url.lower()
            if url in inspected_urls:
                continue
            inspected_urls.add(url)
            link_risks = []

            try:
                parsed = urlparse(url)
                domain = normalize_hostname(url)

                # 检查 HTTP
                if parsed.scheme == 'http':
                    link_risks.append("HTTP不安全")
                    total_risk += 5

                # 检查 IP 地址
                if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
                    link_risks.append("IP地址链接")
                    total_risk += 15

                # 检查可疑 TLD
                for tld in self.SUSPICIOUS_TLDS:
                    if domain.endswith(tld):
                        link_risks.append(f"可疑后缀{tld}")
                        total_risk += 10
                        break

                # 检查品牌仿冒
                for brand, legit_domains in self.BRAND_DOMAINS.items():
                    if brand in domain:
                        is_legit = is_same_or_subdomain(domain, legit_domains)
                        if not is_legit:
                            link_risks.append(f"仿冒{brand}")
                            total_risk += 20
                            break

                # 检查字符混淆
                confusables = [('0', 'o'), ('1', 'l'), ('1', 'i'), ('rn', 'm'), ('vv', 'w')]
                for fake, real in confusables:
                    if fake in domain:
                        corrected = domain.replace(fake, real)
                        for brand in self.BRAND_DOMAINS:
                            if brand in corrected and brand not in domain:
                                link_risks.append(f"字符混淆({fake}→{real})")
                                total_risk += 20
                                break
                        break

            except Exception:
                link_risks.append("URL异常")
                total_risk += 5

            if link_risks:
                url_display = url[:40] + "..." if len(url) > 40 else url
                evidence.append(f"{url_display} [{', '.join(link_risks)}]")

        triggered = total_risk > 0

        return self._create_result(
            triggered=triggered,
            score=total_risk,
            evidence=evidence[:5],
            description=f"发现{len(evidence)}个可疑链接" if triggered else "未发现可疑链接"
        )


class FromReplyMismatchRule(BaseRule):
    """规则3: From与Reply-To不一致检测"""

    rule_id = "R003_from_reply_mismatch"
    rule_name = "发件人与回复地址不一致"
    severity = Severity.HIGH
    max_score = 20

    def check(self, email: EmailInput) -> RuleResult:
        from_addr = email.parsed.from_addr.address.lower()
        reply_to = email.parsed.reply_to.address.lower() if email.parsed.reply_to else ""

        evidence = []
        triggered = False
        score = 0

        if reply_to and from_addr and reply_to != from_addr:
            triggered = True

            from_domain = email.parsed.from_addr.domain
            reply_domain = email.parsed.reply_to.domain if email.parsed.reply_to else ""

            if from_domain != reply_domain:
                score = self.max_score
                evidence = [f"From域名: {from_domain}", f"Reply-To域名: {reply_domain}"]
                description = "发件地址与回复地址域名不同"
            else:
                score = 10
                evidence = [f"From: {from_addr}", f"Reply-To: {reply_to}"]
                description = "发件地址与回复地址不同"
        else:
            description = "From与Reply-To一致"

        return self._create_result(
            triggered=triggered,
            score=score,
            evidence=evidence,
            description=description
        )


class SpoofedBrandRule(BaseRule):
    """规则4: 品牌仿冒检测"""

    rule_id = "R004_spoofed_brand"
    rule_name = "品牌仿冒检测"
    severity = Severity.HIGH
    max_score = 20

    BRAND_INFO = {
        'amazon': (['amazon', 'aws'], ['amazon.com', 'amazon.co.uk', 'amazonses.com']),
        'paypal': (['paypal'], ['paypal.com']),
        'apple': (['apple', 'icloud', 'itunes'], ['apple.com', 'icloud.com']),
        'microsoft': (['microsoft', 'outlook', 'office365'], ['microsoft.com', 'outlook.com']),
        'google': (['google', 'gmail', 'youtube'], ['google.com', 'gmail.com']),
        'netflix': (['netflix'], ['netflix.com']),
        'bank': (['bank', 'banking', '银行'], []),
    }

    def check(self, email: EmailInput) -> RuleResult:
        from_name = email.parsed.from_addr.name.lower()
        from_domain = email.parsed.from_addr.domain
        subject = email.parsed.subject.lower()

        evidence = []
        triggered = False
        score = 0

        check_text = f"{from_name} {subject}"

        for brand, (keywords, legit_domains) in self.BRAND_INFO.items():
            brand_mentioned = any(kw in check_text for kw in keywords)

            if brand_mentioned and from_domain:
                if legit_domains:
                    is_legit = is_same_or_subdomain(from_domain, legit_domains)
                    if not is_legit:
                        triggered = True
                        score = self.max_score
                        evidence.append(f"声称{brand.upper()}但域名为{from_domain}")
                        break
                elif brand == 'bank':
                    triggered = True
                    score = 15
                    evidence.append(f"涉及银行内容，域名: {from_domain}")

        return self._create_result(
            triggered=triggered,
            score=score,
            evidence=evidence,
            description=evidence[0] if evidence else "未发现品牌仿冒"
        )


class SensitiveRequestRule(BaseRule):
    """规则5: 敏感信息索取检测"""

    rule_id = "R005_sensitive_request"
    rule_name = "敏感信息索取检测"
    severity = Severity.MEDIUM
    max_score = 18

    STRONG_PATTERNS = [
        (r'(?:\bpassword\b|密码|口令)', '密码'),
        (r'(?:\bcredit card\b|信用卡|银行卡)', '银行卡或信用卡'),
        (r'(?:\bssn\b|\bsocial security\b|身份证)', '身份信息'),
        (r'(?:\baccount.{0,10}number\b|账[号户])', '账号信息'),
        (r'(?:\bcvv\b|\bcvc\b|\bsecurity code\b|安全码)', '安全码'),
        (r'(?:\bpin\s*(?:code|number)?\b|PIN码|PIN 码)', 'PIN 码'),
        (r'(?:\b(?:login|sign.?in).{0,10}(?:credentials|details|information)\b|登录.{0,10}(?:凭据|信息))', '登录凭据'),
    ]
    CONTEXT_PATTERNS = [
        (r'(?:\b(?:verify|confirm|update).{0,15}(?:information|details|info)\b|(?:验证|确认|更新).{0,15}资料)', '验证资料'),
        (r'(?:\bwire transfer\b|电汇|转账)', '转账要求'),
        (r'(?:\bbitcoin\b|\bbtc\b|\bcrypto\b|加密货币)', '加密货币'),
    ]

    def check(self, email: EmailInput) -> RuleResult:
        text = f"{email.parsed.subject} {email.parsed.body_text}".lower()
        evidence = []
        strong_hits = set()
        context_hits = set()

        for pattern, label in self.STRONG_PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                strong_hits.add(label)

        for pattern, label in self.CONTEXT_PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                context_hits.add(label)

        evidence.extend(sorted(strong_hits))
        evidence.extend(sorted(context_hits))

        has_link_context = len(email.parsed.links) > 0
        triggered = (
            len(strong_hits) >= 1 or
            len(context_hits) >= 2 or
            (len(context_hits) >= 1 and has_link_context)
        )
        score = len(strong_hits) * 8 + len(context_hits) * 4
        if context_hits and has_link_context:
            score += 2

        return self._create_result(
            triggered=triggered,
            score=score,
            evidence=evidence[:5],
            description=(
                f"发现敏感信息索取信号：{', '.join(evidence[:3])}"
                if triggered else "未发现明显的敏感信息索取"
            )
        )


class AbnormalLinkPatternRule(BaseRule):
    """规则6: 链接模式异常检测"""

    rule_id = "R006_link_pattern"
    rule_name = "链接模式异常检测"
    severity = Severity.LOW
    max_score = 12

    def check(self, email: EmailInput) -> RuleResult:
        links = email.parsed.links
        link_count = len(links)
        body_length = len(email.parsed.body_text)

        evidence = []
        triggered = False
        score = 0

        # 短邮件多链接
        if body_length < 300 and link_count >= 2:
            triggered = True
            score += 8
            evidence.append(f"短邮件({body_length}字符)含{link_count}链接")
        elif link_count >= 5:
            triggered = True
            score += 6
            evidence.append(f"链接数量多: {link_count}个")

        # 重复链接
        if link_count >= 2:
            urls = [l.url for l in links]
            duplicates = [url for url, count in Counter(urls).items() if count >= 2]
            if duplicates:
                triggered = True
                score += 6
                max_repeat = max(urls.count(url) for url in duplicates)
                evidence.append(f"同一链接重复出现{max_repeat}次")

        # 显示文本与URL不符
        for link in links:
            display = link.text.lower()
            if display.startswith('http') and display != link.url.lower():
                triggered = True
                score += 10
                evidence.append("链接文本与URL不符")
                break

        return self._create_result(
            triggered=triggered,
            score=score,
            evidence=evidence[:3],
            description=evidence[0] if evidence else f"链接模式正常({link_count}个)"
        )


class AuthenticationFailureRule(BaseRule):
    """规则7: 邮件认证失败检测"""

    rule_id = "R007_auth_failure"
    rule_name = "邮件认证失败检测"
    severity = Severity.HIGH
    max_score = 20

    def check(self, email: EmailInput) -> RuleResult:
        headers = email.parsed.headers or {}
        auth_text = get_header_value(
            headers,
            "Authentication-Results",
            "ARC-Authentication-Results",
            "Received-SPF",
        ).lower()

        evidence = []
        score = 0

        checks = [
            (r'\bspf=fail\b|\breceived-spf:\s*fail\b|\bspf\s*=\s*fail\b', "SPF 失败", 8),
            (r'\bspf=softfail\b|\bspf\s*=\s*softfail\b', "SPF softfail", 4),
            (r'\bdkim=fail\b|\bdkim\s*=\s*fail\b', "DKIM 失败", 7),
            (r'\bdmarc=fail\b|\bdmarc\s*=\s*fail\b', "DMARC 失败", 8),
        ]

        for pattern, label, points in checks:
            if re.search(pattern, auth_text, re.IGNORECASE):
                evidence.append(label)
                score += points

        triggered = bool(evidence)
        description = (
            f"检测到邮件认证异常：{'、'.join(evidence)}"
            if triggered else "未发现邮件认证失败信号"
        )

        return self._create_result(
            triggered=triggered,
            score=score,
            evidence=evidence,
            description=description
        )


class AttachmentRiskRule(BaseRule):
    """规则8: 附件风险检测"""

    rule_id = "R008_attachment_risk"
    rule_name = "附件风险检测"
    severity = Severity.HIGH
    max_score = 20

    HIGH_RISK_EXTENSIONS = {
        ".exe", ".scr", ".js", ".jse", ".vbs", ".bat", ".cmd", ".com", ".pif", ".hta", ".ps1", ".iso", ".img"
    }
    MEDIUM_RISK_EXTENSIONS = {".zip", ".rar", ".7z", ".html", ".htm"}
    MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm"}
    BAIT_KEYWORDS = [
        "invoice", "payment", "receipt", "document", "scan", "verify", "statement",
        "发票", "付款", "收据", "附件", "对账单", "验证", "扫描件"
    ]

    def check(self, email: EmailInput) -> RuleResult:
        attachments = email.parsed.attachments
        if not attachments:
            return self._create_result(False, description="未发现附件")

        text = f"{email.parsed.subject} {email.parsed.body_text}".lower()
        evidence = []
        score = 0

        for attachment in attachments:
            name = (attachment.filename or "").lower()
            ext = filename_extension(name)

            if re.search(r'\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|html?)\.(exe|scr|js|vbs|bat|cmd|com|hta|ps1)$', name):
                evidence.append(f"双扩展名附件: {attachment.filename}")
                score += 12
                continue

            if ext in self.HIGH_RISK_EXTENSIONS:
                evidence.append(f"高风险附件: {attachment.filename}")
                score += 12
            elif ext in self.MACRO_EXTENSIONS:
                evidence.append(f"含宏文档: {attachment.filename}")
                score += 10
            elif ext in self.MEDIUM_RISK_EXTENSIONS:
                evidence.append(f"需谨慎附件: {attachment.filename}")
                score += 6

        if evidence and any(keyword in text for keyword in self.BAIT_KEYWORDS):
            evidence.append("邮件内容包含诱导打开附件的语义")
            score += 4

        triggered = bool(evidence)
        description = evidence[0] if evidence else "附件未发现明显风险"

        return self._create_result(
            triggered=triggered,
            score=score,
            evidence=evidence[:5],
            description=description
        )


class HtmlFormRule(BaseRule):
    """规则9: HTML 表单检测"""

    rule_id = "R009_html_form"
    rule_name = "HTML 表单检测"
    severity = Severity.HIGH
    max_score = 18

    def check(self, email: EmailInput) -> RuleResult:
        html = (email.parsed.body_html or "").lower()
        if not html:
            return self._create_result(False, description="未发现 HTML 表单")

        evidence = []
        score = 0

        has_form = "<form" in html
        has_password = bool(re.search(r'type=["\']?password["\']?', html))
        has_submit = bool(re.search(r'type=["\']?(submit|button)["\']?|<button', html))
        has_action = "action=" in html

        if has_form:
            evidence.append("邮件正文包含 HTML 表单")
            score += 8
        if has_password:
            evidence.append("表单包含密码输入框")
            score += 8
        if has_submit:
            evidence.append("表单包含提交按钮")
            score += 4
        if has_action:
            evidence.append("表单定义了提交目标")
            score += 2

        triggered = has_password or (has_form and has_submit)
        description = evidence[0] if triggered else "未发现可疑 HTML 表单"

        return self._create_result(
            triggered=triggered,
            score=score,
            evidence=evidence[:4],
            description=description
        )


class DisplayNameImpersonationRule(BaseRule):
    """规则10: 显示名仿冒检测"""

    rule_id = "R010_display_name_impersonation"
    rule_name = "显示名仿冒检测"
    severity = Severity.HIGH
    max_score = 18

    PUBLIC_EMAIL_DOMAINS = {
        "gmail.com", "outlook.com", "hotmail.com", "live.com",
        "yahoo.com", "qq.com", "163.com", "126.com"
    }
    ROLE_KEYWORDS = [
        "support", "security", "billing", "account", "accounts", "helpdesk", "customer service",
        "admin", "administrator", "finance", "hr", "payroll", "客服", "支持", "安全", "账单", "管理员", "财务", "人事"
    ]
    BRAND_INFO = SpoofedBrandRule.BRAND_INFO

    def check(self, email: EmailInput) -> RuleResult:
        from_name = (email.parsed.from_addr.name or "").strip().lower()
        from_domain = email.parsed.from_addr.domain

        if not from_name or not from_domain:
            return self._create_result(False, description="未发现显示名仿冒")

        evidence = []
        score = 0

        for brand, (keywords, legit_domains) in self.BRAND_INFO.items():
            if any(keyword in from_name for keyword in keywords) and legit_domains and not is_same_or_subdomain(from_domain, legit_domains):
                evidence.append(f"显示名提及 {brand.upper()}，但发件域名为 {from_domain}")
                score += 14
                break

        if any(keyword in from_name for keyword in self.ROLE_KEYWORDS) and from_domain in self.PUBLIC_EMAIL_DOMAINS:
            evidence.append(f"官方风格显示名使用公共邮箱域名 {from_domain}")
            score += 10

        triggered = bool(evidence)
        description = evidence[0] if triggered else "未发现显示名仿冒"

        return self._create_result(
            triggered=triggered,
            score=score,
            evidence=evidence[:3],
            description=description
        )


class IdentityContentMismatchRule(BaseRule):
    """规则11: 身份与内容场景不匹配检测"""

    rule_id = "R011_identity_content_mismatch"
    rule_name = "身份与内容场景不匹配检测"
    severity = Severity.MEDIUM
    max_score = 18

    BRAND_INFO = SpoofedBrandRule.BRAND_INFO
    COURIER_KEYWORDS = ["package", "delivery", "shipment", "tracking", "包裹", "快递", "物流", "投递"]
    COURIER_DOMAIN_TOKENS = ["dhl", "fedex", "ups", "usps", "ems", "sf", "yto", "zto", "sto", "yunda", "jd"]
    BANK_KEYWORDS = ["bank", "banking", "credit card", "cvv", "security code", "银行卡", "信用卡", "银行", "安全码", "验证码"]
    BANK_DOMAIN_TOKENS = ["bank", "icbc", "ccb", "abc", "boc", "cmb", "psbc", "bankof", "citibank", "hsbc"]

    def check(self, email: EmailInput) -> RuleResult:
        sender_domain = email.parsed.from_addr.domain
        if not sender_domain:
            return self._create_result(False, description="无法判断发件人与内容场景是否匹配")

        text = f"{email.parsed.subject} {email.parsed.body_text}".lower()
        has_link = bool(email.parsed.links)
        evidence = []
        score = 0

        for brand, (keywords, legit_domains) in self.BRAND_INFO.items():
            if brand == "bank":
                continue
            if any(keyword in text for keyword in keywords) and not is_same_or_subdomain(sender_domain, legit_domains):
                evidence.append(f"正文声称与 {brand.upper()} 相关，但发件域名为 {sender_domain}")
                score += 12
                break

        if any(keyword in text for keyword in self.COURIER_KEYWORDS) and not any(token in sender_domain for token in self.COURIER_DOMAIN_TOKENS) and has_link:
            evidence.append(f"邮件内容像快递通知，但发件域名与快递场景不符: {sender_domain}")
            score += 8

        if any(keyword in text for keyword in self.BANK_KEYWORDS) and not any(token in sender_domain for token in self.BANK_DOMAIN_TOKENS) and (has_link or re.search(r'密码|登录|verify|confirm|update', text, re.IGNORECASE)):
            evidence.append(f"邮件内容像银行或支付通知，但发件域名不匹配: {sender_domain}")
            score += 8

        triggered = bool(evidence)
        description = evidence[0] if triggered else "未发现身份与内容场景不匹配"

        return self._create_result(
            triggered=triggered,
            score=score,
            evidence=evidence[:4],
            description=description
        )


def get_all_rules() -> List[BaseRule]:
    """获取所有内置规则实例"""
    return [
        UrgencyLanguageRule(),
        SuspiciousLinkRule(),
        FromReplyMismatchRule(),
        SpoofedBrandRule(),
        SensitiveRequestRule(),
        AbnormalLinkPatternRule(),
        AuthenticationFailureRule(),
        AttachmentRiskRule(),
        HtmlFormRule(),
        DisplayNameImpersonationRule(),
        IdentityContentMismatchRule(),
    ]

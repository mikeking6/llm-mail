"""
Build a project-specific evaluation dataset from public corpora plus
high-quality supplemental samples tailored to this phishing detector.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

BUNDLE_ROOT = Path(__file__).resolve().parent


ROOT = BUNDLE_ROOT
OUTPUT_PHISHING = ROOT / "project_eval_phishing.json"
OUTPUT_LEGITIMATE = ROOT / "project_eval_legitimate.json"
OUTPUT_SOURCES = ROOT / "project_eval_dataset_sources.md"

PUBLIC_DATASETS = {
    "nazario": {
        "path": ROOT / "Nazario.csv",
        "source_name": "rokibulroni/Phishing-Email-Dataset - Nazario",
        "source_ref": "https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/Nazario.csv",
        "source_type": "public_curated",
    },
    "ceas": {
        "path": ROOT / "CEAS_08.csv",
        "source_name": "rokibulroni/Phishing-Email-Dataset - CEAS_08",
        "source_ref": "https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/CEAS_08.csv",
        "source_type": "public_curated",
    },
    "enron": {
        "path": ROOT / "Enron.csv",
        "source_name": "rokibulroni/Phishing-Email-Dataset - Enron",
        "source_ref": "https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/Enron.csv",
        "source_type": "public_curated",
    },
    "spamassassin": {
        "path": ROOT / "SpamAssasin.csv",
        "source_name": "rokibulroni/Phishing-Email-Dataset - SpamAssasin",
        "source_ref": "https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/SpamAssasin.csv",
        "source_type": "public_curated",
    },
    "phishing_email": {
        "path": ROOT / "Phishing_Email.csv",
        "source_name": "zefang-liu/phishing-email-dataset",
        "source_ref": "https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/blob/main/Phishing_Email.csv",
        "source_type": "public_curated_reformatted",
    },
}

TARGET_COUNTS = {
    "public_phishing_nazario": 85,
    "public_phishing_ceas": 25,
    "public_phishing_text": 0,
    "public_legitimate_enron": 70,
    "public_legitimate_spamassassin": 40,
    "public_legitimate_text": 0,
    "supplemental_phishing": 10,
    "supplemental_legitimate": 10,
}

PHISH_STRONG_PATTERNS = re.compile(
    r"account|verify|login|sign\s*in|webmail|mailbox|password|security|bank|paypal|microsoft|google|apple|amazon|"
    r"suspend|reactivat|confirm|credential|invoice|payment|wire|remittance|delivery|dhl|fedex|ups|customs|tax|refund|"
    r"ssn|credit card|gift card|btc|wallet|crypto|office365|icloud|outlook|zoom|github",
    re.IGNORECASE,
)
PHISH_HIGH_RISK_PATTERNS = re.compile(
    r"password|credit card|bank|ssn|social security|wire transfer|gift card|wallet|crypto|verify your account|"
    r"confirm your account|security alert|unauthorized|suspended|de-activation|reactivate|mailbox quota|payroll|invoice due",
    re.IGNORECASE,
)
LEGIT_WORK_PATTERNS = re.compile(
    r"meeting|schedule|attached|report|project|budget|review|update|discussion|conference|presentation|"
    r"approval|contract|agenda|minutes|forecast|proposal|follow up|thanks",
    re.IGNORECASE,
)
LEGIT_NOTIFICATION_PATTERNS = re.compile(
    r"receipt|purchase|newsletter|digest|device|security settings|invoice|shipment|order|statement|calendar|"
    r"library|release notes|sign in|notification",
    re.IGNORECASE,
)
NOISY_PATTERNS = re.compile(
    r"viagra|cialis|porn|sex|lover|mortgage|loan|casino|replica|medication|prescrip|pharmacy|weight loss",
    re.IGNORECASE,
)
URL_PATTERN = re.compile(r"https?://\S+")


def normalize_text(text: str) -> str:
    text = text.replace("\x00", " ")
    text = text.replace("\r", "\n")
    text = re.sub(r"\n{3,}", "\n\n", text)
    text = re.sub(r"[ \t]+", " ", text)
    return text.strip()


def truncate_body(text: str, max_len: int = 2200) -> str:
    text = normalize_text(text)
    if len(text) <= max_len:
        return text
    cut = text[:max_len]
    last_break = max(cut.rfind("\n"), cut.rfind(". "), cut.rfind(" "))
    if last_break > 400:
        cut = cut[:last_break]
    return cut.strip() + " ..."


def make_email_content(
    sender: str,
    receiver: str,
    date: str,
    subject: str,
    body: str,
    reply_to: Optional[str] = None,
    extra_headers: Optional[Dict[str, str]] = None,
) -> str:
    lines = [
        f"From: {normalize_text(sender) or 'unknown@example.com'}",
        f"To: {normalize_text(receiver) or 'user@example.com'}",
        f"Date: {normalize_text(date) or 'Unknown'}",
        f"Subject: {normalize_text(subject) or '(No Subject)'}",
    ]
    if reply_to:
        lines.append(f"Reply-To: {normalize_text(reply_to)}")
    if extra_headers:
        for key, value in extra_headers.items():
            lines.append(f"{key}: {normalize_text(value)}")
    lines.append("")
    lines.append(truncate_body(body))
    return "\n".join(lines)


def derive_subject(text: str, fallback: str) -> str:
    text = normalize_text(text)
    if not text:
        return fallback
    first_line = text.split("\n", 1)[0].strip(" -:;,.")
    if 8 <= len(first_line) <= 90:
        return first_line
    words = re.findall(r"[A-Za-z0-9][A-Za-z0-9'/-]*", text)
    if not words:
        return fallback
    return " ".join(words[:8])[:90]


def stable_key(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", errors="ignore")).hexdigest()


def looks_reasonable(text: str, min_len: int = 120, max_len: int = 4000) -> bool:
    body_len = len(normalize_text(text))
    return min_len <= body_len <= max_len


def extract_sender_domain(sender: str) -> str:
    match = re.search(r'@([^>\s]+)', sender or "")
    return match.group(1).lower() if match else ""


def pick_auth_profile(label: str, sample_key: str) -> str:
    bucket = int(stable_key(f"{label}|{sample_key}")[:8], 16) % 100
    if label == "phishing":
        if bucket < 70:
            return "fail"
        if bucket < 90:
            return "none"
        return "pass"
    if bucket < 80:
        return "pass"
    if bucket < 95:
        return "none"
    return "fail"


def default_auth_headers(label: str, sender: str, sample_key: str = "") -> Dict[str, str]:
    domain = extract_sender_domain(sender) or "unknown.example"
    profile = pick_auth_profile(label, sample_key or sender)
    if profile == "none":
        return {}
    if profile == "fail":
        return {
            "Authentication-Results": (
                f"mx.project-eval.local; spf=fail smtp.mailfrom={domain}; "
                f"dkim=fail header.d={domain}; dmarc=fail action=quarantine"
            ),
            "Received-SPF": f"fail (project-eval.local: domain of {domain} does not designate sender host)",
        }
    return {
        "Authentication-Results": (
            f"mx.project-eval.local; spf=pass smtp.mailfrom={domain}; "
            f"dkim=pass header.d={domain}; dmarc=pass action=none"
        ),
        "Received-SPF": f"pass (project-eval.local: domain of {domain} designates sender host)",
    }


def merge_headers(base: Dict[str, str], extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    headers = dict(base)
    if extra:
        headers.update(extra)
    return headers


def build_html_form_body(
    intro_text: str,
    action_url: str,
    submit_label: str,
    outro_text: str = "",
) -> str:
    parts = [
        "<html>",
        "<body>",
        f"<p>{intro_text}</p>",
        f'<form action="{action_url}" method="post">',
        '<label>Email</label><input type="email" name="email" />',
        '<label>Password</label><input type="password" name="password" />',
        '<label>Verification Code</label><input type="text" name="otp" />',
        f'<button type="submit">{submit_label}</button>',
        "</form>",
    ]
    if outro_text:
        parts.append(f"<p>{outro_text}</p>")
    parts.extend(["</body>", "</html>"])
    return "\n".join(parts)


def infer_phishing_category(text: str) -> str:
    lowered = text.lower()
    if any(k in lowered for k in ("dhl", "fedex", "ups", "delivery", "shipment", "customs")):
        return "delivery_scam"
    if any(k in lowered for k in ("invoice", "wire transfer", "remittance", "payroll", "payment", "bank", "refund")):
        return "financial_fraud"
    if any(k in lowered for k in ("helpdesk", "mailbox", "office365", "outlook", "webmail", "zoom", "github")):
        return "tech_support"
    if any(k in lowered for k in ("paypal", "microsoft", "google", "apple", "amazon", "netflix", "bank")):
        return "brand_impersonation"
    if any(k in lowered for k in ("password", "verify", "confirm", "login", "sign in", "credential")):
        return "credential_theft"
    return "urgency_scam"


def infer_phishing_level(text: str) -> str:
    score = 0
    if URL_PATTERN.search(text):
        score += 2
    if PHISH_STRONG_PATTERNS.search(text):
        score += 2
    strong_hits = len(PHISH_HIGH_RISK_PATTERNS.findall(text))
    score += min(strong_hits, 4)
    if any(k in text.lower() for k in ("final warning", "within 24", "within 48", "urgent", "immediately", "suspend")):
        score += 1
    return "high" if score >= 4 else "medium"


def infer_legitimate_category(text: str) -> str:
    lowered = text.lower()
    if any(k in lowered for k in ("receipt", "purchase", "order", "statement", "invoice")):
        return "receipt"
    if any(k in lowered for k in ("newsletter", "digest", "release notes")):
        return "newsletter"
    if any(k in lowered for k in ("device", "sign in", "security settings", "calendar", "notification")):
        return "notification"
    if any(k in lowered for k in ("library", "course", "student", "campus")):
        return "education"
    return "work"


@dataclass
class Sample:
    id: str
    label: str
    expected_level: str
    category: str
    content: str
    source_name: str
    source_ref: str
    source_type: str
    curation_notes: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "id": self.id,
            "label": self.label,
            "expected_level": self.expected_level,
            "category": self.category,
            "content": self.content,
            "source_name": self.source_name,
            "source_ref": self.source_ref,
            "source_type": self.source_type,
            "curation_notes": self.curation_notes,
        }


def ensure_inputs_exist() -> None:
    missing = [cfg["path"].name for cfg in PUBLIC_DATASETS.values() if not cfg["path"].exists()]
    if missing:
        raise FileNotFoundError(f"Missing required public datasets: {', '.join(missing)}")


def load_csv_rows(path: Path) -> Iterable[Dict[str, str]]:
    csv.field_size_limit(2147483647)
    with path.open("r", encoding="utf-8", errors="ignore", newline="") as handle:
        yield from csv.DictReader(handle)


def heuristic_signal_score(content: str) -> int:
    text = content.lower()
    signal = 0
    signal += min(len(URL_PATTERN.findall(text)) * 2, 8)
    signal += min(len(PHISH_STRONG_PATTERNS.findall(text)), 10)
    signal += min(len(PHISH_HIGH_RISK_PATTERNS.findall(text)) * 2, 10)
    if "<form" in text and "password" in text:
        signal += 4
    if "reply-to:" in text:
        signal += 2
    if "spf=fail" in text or "dmarc=fail" in text:
        signal += 3
    return signal


def select_from_buckets(
    pools: Dict[str, List[Sample]],
    target: int,
    preferred_ratio: Dict[str, float],
) -> List[Sample]:
    selected: List[Sample] = []
    used = set()
    order = ["low", "medium", "high"]
    quotas = {name: int(target * preferred_ratio.get(name, 0.0)) for name in order}
    consumed = sum(quotas.values())
    quotas["medium"] += max(target - consumed, 0)

    for bucket in order:
        for sample in pools[bucket]:
            key = stable_key(sample.label + sample.content)
            if key in used:
                continue
            selected.append(sample)
            used.add(key)
            if len([s for s in selected if s in pools[bucket]]) >= quotas[bucket]:
                break

    if len(selected) < target:
        merged = pools["low"] + pools["medium"] + pools["high"]
        merged.sort(key=lambda sample: stable_key(sample.content))
        for sample in merged:
            key = stable_key(sample.label + sample.content)
            if key in used:
                continue
            selected.append(sample)
            used.add(key)
            if len(selected) >= target:
                break

    return selected[:target]


def select_candidates(
    rows: Iterable[Dict[str, str]],
    formatter: Callable[[Dict[str, str]], Optional[Sample]],
    target: int,
    label: str,
) -> List[Sample]:
    pools = {"low": [], "medium": [], "high": []}
    seen = set()
    for row in rows:
        sample = formatter(row)
        if not sample:
            continue
        key = stable_key(sample.label + sample.content)
        if key in seen:
            continue
        seen.add(key)
        signal = heuristic_signal_score(sample.content)
        if signal <= 6:
            pools["low"].append(sample)
        elif signal <= 13:
            pools["medium"].append(sample)
        else:
            pools["high"].append(sample)

    for bucket in pools.values():
        bucket.sort(key=lambda sample: stable_key(sample.content))

    if label == "phishing":
        ratio = {"low": 0.05, "medium": 0.3, "high": 0.65}
    else:
        ratio = {"low": 0.7, "medium": 0.25, "high": 0.05}
    return select_from_buckets(pools, target, ratio)


def format_nazario(row: Dict[str, str]) -> Optional[Sample]:
    if row.get("label") != "1":
        return None
    sender = row.get("sender", "")
    subject = row.get("subject", "")
    body = row.get("body", "")
    text = f"{subject}\n{body}"
    if "MAILER-DAEMON" in sender.upper():
        return None
    if not looks_reasonable(text):
        return None
    if not PHISH_STRONG_PATTERNS.search(text):
        return None
    content = make_email_content(
        sender=sender,
        receiver=row.get("receiver", ""),
        date=row.get("date", ""),
        subject=subject,
        body=body,
        extra_headers=default_auth_headers("phishing", sender, sample_key=text),
    )
    return Sample(
        id="",
        label="phishing",
        expected_level=infer_phishing_level(text),
        category=infer_phishing_category(text),
        content=content,
        source_name=PUBLIC_DATASETS["nazario"]["source_name"],
        source_ref=PUBLIC_DATASETS["nazario"]["source_ref"],
        source_type=PUBLIC_DATASETS["nazario"]["source_type"],
        curation_notes="Selected from Nazario public phishing corpus; retained samples with clear account, verification, billing, or delivery lures.",
    )


def format_ceas(row: Dict[str, str]) -> Optional[Sample]:
    if row.get("label") != "1":
        return None
    subject = row.get("subject", "")
    body = row.get("body", "")
    text = f"{subject}\n{body}"
    if not looks_reasonable(text):
        return None
    if NOISY_PATTERNS.search(text):
        return None
    if not PHISH_STRONG_PATTERNS.search(text):
        return None
    content = make_email_content(
        sender=row.get("sender", ""),
        receiver=row.get("receiver", ""),
        date=row.get("date", ""),
        subject=subject,
        body=body,
        extra_headers=default_auth_headers("phishing", row.get("sender", ""), sample_key=text),
    )
    return Sample(
        id="",
        label="phishing",
        expected_level=infer_phishing_level(text),
        category=infer_phishing_category(text),
        content=content,
        source_name=PUBLIC_DATASETS["ceas"]["source_name"],
        source_ref=PUBLIC_DATASETS["ceas"]["source_ref"],
        source_type=PUBLIC_DATASETS["ceas"]["source_type"],
        curation_notes="Selected from CEAS_08 public corpus; filtered to keep phishing-like account, invoice, or delivery texts and exclude generic promotion spam.",
    )


def format_enron(row: Dict[str, str]) -> Optional[Sample]:
    if row.get("label") != "0":
        return None
    subject = row.get("subject", "")
    body = row.get("body", "")
    text = f"{subject}\n{body}"
    if not looks_reasonable(text, min_len=80, max_len=2600):
        return None
    if NOISY_PATTERNS.search(text):
        return None
    if not (LEGIT_WORK_PATTERNS.search(text) or LEGIT_NOTIFICATION_PATTERNS.search(text)):
        return None
    content = make_email_content(
        sender="colleague@enron.com",
        receiver="employee@enron.com",
        date="2001-01-01",
        subject=subject,
        body=body,
        extra_headers=default_auth_headers("legitimate", "colleague@enron.com", sample_key=text),
    )
    return Sample(
        id="",
        label="legitimate",
        expected_level="low",
        category=infer_legitimate_category(text),
        content=content,
        source_name=PUBLIC_DATASETS["enron"]["source_name"],
        source_ref=PUBLIC_DATASETS["enron"]["source_ref"],
        source_type=PUBLIC_DATASETS["enron"]["source_type"],
        curation_notes="Selected from Enron ham emails; retained readable work and office communication samples for legitimate baseline evaluation.",
    )


def format_spamassassin(row: Dict[str, str]) -> Optional[Sample]:
    if row.get("label") != "0":
        return None
    subject = row.get("subject", "")
    body = row.get("body", "")
    text = f"{subject}\n{body}"
    if not looks_reasonable(text, min_len=80, max_len=2600):
        return None
    if NOISY_PATTERNS.search(text):
        return None
    if not (LEGIT_WORK_PATTERNS.search(text) or LEGIT_NOTIFICATION_PATTERNS.search(text)):
        return None
    content = make_email_content(
        sender=row.get("sender", ""),
        receiver=row.get("receiver", ""),
        date=row.get("date", ""),
        subject=subject,
        body=body,
        extra_headers=default_auth_headers("legitimate", row.get("sender", ""), sample_key=text),
    )
    return Sample(
        id="",
        label="legitimate",
        expected_level="low",
        category=infer_legitimate_category(text),
        content=content,
        source_name=PUBLIC_DATASETS["spamassassin"]["source_name"],
        source_ref=PUBLIC_DATASETS["spamassassin"]["source_ref"],
        source_type=PUBLIC_DATASETS["spamassassin"]["source_type"],
        curation_notes="Selected from SpamAssassin ham messages; retained non-promotional discussion and update emails.",
    )


def format_public_text(row: Dict[str, str], phishing: bool) -> Optional[Sample]:
    label = row.get("Email Type", "").strip()
    expected = "Phishing Email" if phishing else "Safe Email"
    if label != expected:
        return None
    body = row.get("Email Text", "")
    if not looks_reasonable(body, min_len=120, max_len=2200):
        return None
    if phishing:
        if NOISY_PATTERNS.search(body):
            return None
        if not PHISH_STRONG_PATTERNS.search(body):
            return None
        subject = derive_subject(body, "Security notice")
        sender = "Security Team <alerts@external-message.example>"
        receiver = "user@example.com"
        category = infer_phishing_category(body)
        expected_level = infer_phishing_level(body)
        notes = "Selected from text-only phishing corpus and reformatted into simple email headers for this project's parser."
    else:
        if NOISY_PATTERNS.search(body):
            return None
        if not (LEGIT_WORK_PATTERNS.search(body) or LEGIT_NOTIFICATION_PATTERNS.search(body)):
            return None
        subject = derive_subject(body, "Work update")
        sender = "Team Update <updates@community-mail.example>"
        receiver = "member@example.com"
        category = infer_legitimate_category(body)
        expected_level = "low"
        notes = "Selected from text-only safe-email corpus and reformatted into simple email headers for this project's parser."
    content = make_email_content(
        sender=sender,
        receiver=receiver,
        date="2024-01-01",
        subject=subject,
        body=body,
        extra_headers=default_auth_headers(
            "phishing" if phishing else "legitimate",
            sender,
            sample_key=body,
        ),
    )
    return Sample(
        id="",
        label="phishing" if phishing else "legitimate",
        expected_level=expected_level,
        category=category,
        content=content,
        source_name=PUBLIC_DATASETS["phishing_email"]["source_name"],
        source_ref=PUBLIC_DATASETS["phishing_email"]["source_ref"],
        source_type=PUBLIC_DATASETS["phishing_email"]["source_type"],
        curation_notes=notes,
    )


def supplemental_samples() -> Dict[str, List[Sample]]:
    phishing_items = [
        {
            "subject": "Immediate action required: Microsoft 365 mailbox will be disabled",
            "sender": '"Microsoft 365 Security" <no-reply@ms365-protect-mail.com>',
            "reply_to": "restore@outlook-validate-mail.net",
            "body": "Dear user,\n\nYour Microsoft 365 mailbox exceeded the new security threshold after multiple failed sign-in attempts.\nTo avoid deactivation, verify your mailbox immediately at http://ms365-protect-mail.com/reauth.\nYou must confirm your password and backup email within 12 hours.\n\nSecurity Operations Center",
            "body_html": build_html_form_body(
                "Your Microsoft 365 mailbox will be disabled unless you verify this request immediately.",
                "http://ms365-protect-mail.com/reauth",
                "Verify mailbox",
                "Complete verification within 12 hours to avoid deactivation.",
            ),
            "category": "credential_theft",
            "expected_level": "high",
        },
        {
            "subject": "DHL shipment pending customs fee",
            "sender": '"DHL Express" <tracking@dhl-shipping-fee.top>',
            "body": "Dear customer,\n\nYour parcel cannot be delivered until the customs surcharge of CNY 18.50 is paid.\nPay now at http://dhl-shipping-fee.top/pay and confirm your mobile number and card details.\nFailure to act today will return the parcel to sender.\n\nDHL Delivery Center",
            "category": "delivery_scam",
            "expected_level": "high",
        },
        {
            "subject": "Payroll document shared for April review",
            "sender": '"HR Payroll" <payroll@corp-sharepoint-access.com>',
            "body": "Hello,\n\nThe April salary adjustment sheet is ready for your confirmation.\nOpen the secure payroll file here: http://corp-sharepoint-access.com/payroll-review\nPlease sign in with your company email and password before 6 PM.\n\nHuman Resources",
            "body_html": build_html_form_body(
                "The payroll review file requires secure sign-in before release.",
                "http://corp-sharepoint-access.com/payroll-review",
                "Open payroll file",
                "Use your company email and password before 6 PM.",
            ),
            "category": "financial_fraud",
            "expected_level": "high",
        },
        {
            "subject": "GitHub secret scanning alert on your repository",
            "sender": '"GitHub Security" <noreply@github-security-mail.click>',
            "body": "We detected exposed credentials in a private repository connected to your account.\nReview the incident now at http://github-security-mail.click/review.\nIf you do not confirm ownership within 24 hours, repository access will be suspended.\n\nGitHub Security",
            "category": "brand_impersonation",
            "expected_level": "high",
        },
        {
            "subject": "校园邮箱容量即将到期，请立即验证",
            "sender": '"校园信息中心" <admin@edu-mail-capacity.top>',
            "body": "同学你好，\n\n你的校园邮箱已达到 98% 容量，系统将在今晚 23:00 自动停用该账户。\n请立即访问 http://edu-mail-capacity.top/verify 完成身份验证，并重新输入邮箱密码以扩容。\n逾期将影响教务通知接收。\n\n信息化服务中心",
            "body_html": build_html_form_body(
                "你的校园邮箱容量即将到期，请立即完成账号验证。",
                "http://edu-mail-capacity.top/verify",
                "立即验证",
                "系统将在今晚 23:00 自动停用未验证账户。",
            ),
            "category": "tech_support",
            "expected_level": "high",
        },
        {
            "subject": "招商银行交易异常提醒",
            "sender": '"招商银行安全中心" <alert@cmbc-secure-biz.top>',
            "body": "尊敬的客户：\n\n系统检测到您账户存在异常交易申请，已临时限制转账功能。\n请在 30 分钟内登录 http://cmbc-secure-biz.top/check 完成银行卡号、登录密码和短信验证码确认。\n否则账户将继续冻结。\n\n招商银行",
            "category": "financial_fraud",
            "expected_level": "high",
        },
        {
            "subject": "Zoom meeting recording shared with you",
            "sender": '"Zoom Cloud" <share@zoom-recording-access.site>',
            "body": "A confidential board meeting recording has been shared with you.\nWatch now: http://zoom-recording-access.site/open\nTo view the recording, sign in again with your corporate credentials.\nThis link expires today.\n\nZoom Team",
            "category": "credential_theft",
            "expected_level": "high",
        },
        {
            "subject": "Your tax refund cannot be released",
            "sender": '"Tax Refund Office" <notice@tax-return-fast.online>',
            "body": "We attempted to release your annual tax refund, but the bank account verification failed.\nUpdate your payout details at http://tax-return-fast.online/claim.\nPlease confirm your full name, ID number, bank card number, and mobile verification code.\n\nTax Processing Unit",
            "category": "financial_fraud",
            "expected_level": "high",
        },
        {
            "subject": "WeChat merchant settlement requires re-authentication",
            "sender": '"WeChat Pay Business" <merchant@wechat-biz-secure.link>',
            "body": "Your merchant settlement has been paused due to unusual device changes.\nComplete the review at http://wechat-biz-secure.link/auth.\nPlease submit your login password and payment verification code to restore withdrawals.\n\nWeChat Pay",
            "category": "financial_fraud",
            "expected_level": "high",
        },
        {
            "subject": "Wallet verification needed to avoid USDT withdrawal hold",
            "sender": '"Trust Wallet Compliance" <review@wallet-kyc-alert.info>',
            "body": "A temporary hold has been placed on your USDT withdrawal after a compliance review.\nVerify now at http://wallet-kyc-alert.info/check and confirm your recovery phrase to keep your assets available.\nThis request expires in 2 hours.\n\nCompliance Desk",
            "extra_headers": {
                "X-Priority": "1",
                "X-Mailer": "Compliance Review Gateway",
            },
            "category": "credential_theft",
            "expected_level": "high",
        },
    ]
    legitimate_items = [
        {
            "subject": "GitHub sign-in from a new device",
            "sender": '"GitHub" <noreply@github.com>',
            "body": "Hi developer,\n\nA new device signed in to your GitHub account.\nDevice: Chrome on Windows\nLocation: Shanghai, China\nIf this was you, no action is required.\nReview account security at https://github.com/settings/security.\n\nThe GitHub Team",
            "category": "notification",
        },
        {
            "subject": "Microsoft Teams meeting updated",
            "sender": '"Microsoft Teams" <noreply@email.teams.microsoft.com>',
            "body": "Your project sync meeting has been moved to 15:30 on Thursday.\nJoin details remain unchanged in the calendar invite.\nOpen the meeting in Teams: https://teams.microsoft.com/l/meetup-join/example.\n\nMicrosoft Teams",
            "category": "work",
        },
        {
            "subject": "图书馆到期提醒：请按时归还图书",
            "sender": '"高校图书馆" <notice@library.edu.cn>',
            "body": "同学你好，\n\n你借阅的《计算机网络》将于 4 月 18 日到期，请在到期前办理续借或归还。\n读者中心：https://library.edu.cn/account/books\n如已归还，请忽略此邮件。\n\n图书馆服务台",
            "category": "education",
        },
        {
            "subject": "AWS billing statement for March is ready",
            "sender": '"Amazon Web Services" <no-reply-aws@amazon.com>',
            "body": "Hello,\n\nYour AWS monthly billing statement for March is now available.\nReview usage and invoices in the Billing Console: https://console.aws.amazon.com/billing/home.\nNo reply is needed to this automated message.\n\nAmazon Web Services",
            "category": "receipt",
        },
        {
            "subject": "顺丰速运派件提醒",
            "sender": '"顺丰速运" <service@sf-express.com>',
            "body": "尊敬的客户：\n\n您的快件已到达上海浦东营业点，预计今日 18:00 前派送。\n运单详情请查看：https://www.sf-express.com/cn/sc/dynamic_function/waybill/\n感谢使用顺丰速运。\n\n顺丰速运",
            "category": "notification",
        },
        {
            "subject": "Quarterly budget review material attached",
            "sender": '"Finance Office" <finance@company.com>',
            "body": "Team,\n\nAttached is the updated budget worksheet for Friday's review meeting.\nPlease read the summary notes before the meeting and prepare any questions on travel and software spend.\n\nThanks,\nLina",
            "category": "work",
        },
        {
            "subject": "Google Account storage update",
            "sender": '"Google" <no-reply@accounts.google.com>',
            "body": "Your Google Account storage usage summary is available.\nReview current storage and cleanup suggestions at https://one.google.com/storage.\nThis message is informational only and does not require password confirmation by email.\n\nGoogle Accounts Team",
            "category": "notification",
        },
        {
            "subject": "Flight itinerary confirmation",
            "sender": '"China Eastern Airlines" <service@ceair.com>',
            "body": "Dear passenger,\n\nYour itinerary for flight MU5101 has been confirmed.\nYou can view check-in time and baggage policy at https://www.ceair.com.\nThank you for flying with us.\n\nChina Eastern Airlines",
            "category": "notification",
        },
        {
            "subject": "Release notes for v2.4.1",
            "sender": '"Open Source Maintainers" <updates@oss-project.org>',
            "body": "Version 2.4.1 is now available.\nThis update includes a security patch, log cleanup improvements, and a documentation refresh.\nRead the release notes at https://oss-project.org/releases/2.4.1.\n\nMaintainer Team",
            "category": "newsletter",
        },
        {
            "subject": "Campus workshop registration confirmed",
            "sender": '"Career Center" <events@university.edu>',
            "body": "Your registration for the campus career workshop has been confirmed.\nWorkshop time: Friday 14:00-16:00\nVenue: Student Center Room 302\nDetails: https://career.university.edu/events\n\nCareer Center",
            "category": "education",
        },
    ]
    phishing = []
    for item in phishing_items:
        phishing.append(
            Sample(
                id="",
                label="phishing",
                expected_level=item["expected_level"],
                category=item["category"],
                content=make_email_content(
                    sender=item["sender"],
                    receiver="user@example.com",
                    date="2026-04-01",
                    subject=item["subject"],
                    body=item.get("body_html") or item["body"],
                    reply_to=item.get("reply_to"),
                    extra_headers=merge_headers(
                        default_auth_headers("phishing", item["sender"], sample_key=item["subject"]),
                        item.get("extra_headers"),
                    ),
                ),
                source_name="project supplemental samples",
                source_ref="local_authoring",
                source_type="project_supplement",
                curation_notes="Project-authored supplemental phishing sample covering modern cloud, campus, finance, and delivery scenarios not well represented in older corpora.",
            )
        )
    legitimate = []
    for item in legitimate_items:
        legitimate.append(
            Sample(
                id="",
                label="legitimate",
                expected_level="low",
                category=item["category"],
                content=make_email_content(
                    sender=item["sender"],
                    receiver="user@example.com",
                    date="2026-04-01",
                    subject=item["subject"],
                    body=item["body"],
                    extra_headers=merge_headers(
                        default_auth_headers("legitimate", item["sender"], sample_key=item["subject"]),
                        item.get("extra_headers"),
                    ),
                ),
                source_name="project supplemental samples",
                source_ref="local_authoring",
                source_type="project_supplement",
                curation_notes="Project-authored legitimate sample used to keep modern security notifications, receipts, and campus/work mail in the evaluation mix.",
            )
        )
    return {"phishing": phishing, "legitimate": legitimate}


def assign_ids(samples: List[Sample], prefix: str) -> None:
    for index, sample in enumerate(samples, start=1):
        sample.id = f"{prefix}_{index:03d}"


def write_dataset(path: Path, description: str, samples: List[Sample]) -> None:
    payload = {
        "description": description,
        "version": "2026.04-curated",
        "sample_count": len(samples),
        "samples": [sample.to_dict() for sample in samples],
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def write_sources_doc(phishing: List[Sample], legitimate: List[Sample]) -> None:
    def count_by_source(items: List[Sample]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for item in items:
            counts[item.source_name] = counts.get(item.source_name, 0) + 1
        return counts

    phish_counts = count_by_source(phishing)
    legit_counts = count_by_source(legitimate)
    lines = [
        "# 项目评估数据集来源说明",
        "",
        "该数据集为 `llm-mail` 项目专门整理，数据结构与当前评估器保持一致，可直接被现有评估流程读取。",
        "",
        "## 输出文件",
        "",
        "- `project_eval_phishing.json`",
        "- `project_eval_legitimate.json`",
        "",
        "## 公开数据来源",
        "",
        "- Nazario: https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/Nazario.csv",
        "- CEAS_08: https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/CEAS_08.csv",
        "- Enron: https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/Enron.csv",
        "- SpamAssasin: https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/SpamAssasin.csv",
        "- Phishing_Email: https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/blob/main/Phishing_Email.csv",
        "",
        "## 数据整理原则",
        "",
        "- 仅保留正文长度合适、文本可读、具备邮件内容特征的样本。",
        "- 钓鱼邮件子集优先保留账号验证、凭据窃取、账单支付、物流通知、账户异常、安全提醒等更贴合本项目场景的样本。",
        "- 在钓鱼样本筛选过程中，尽量剔除成人推广、药品广告、赌场推广等与“钓鱼邮件识别系统”主题不一致的普通垃圾邮件。",
        "- 正常邮件子集优先保留办公沟通、系统通知、账单回执、新闻简报、校园服务等样本。",
        "- 对仅包含纯文本内容的数据源，统一补全为简化邮件头格式，便于当前项目解析器稳定处理。",
        "- 为了覆盖新增规则，构建脚本会在样本中混合认证通过/失败/缺失三种头部状态，并为部分补充钓鱼样本生成 HTML 表单结构。",
        "- 不再使用本地规则引擎分数作为样本保留门槛，避免评估集与规则模型同源筛选导致的偏置。",
        "- 抽样时按低/中/高信号强度分桶选取，保证同类样本中存在边界样本与困难样本。",
        "- 额外补充少量项目自编样本，以增强中文场景、校园场景、云服务场景和现代品牌仿冒场景覆盖。",
        "",
        "## 最终样本规模",
        "",
        f"- 钓鱼邮件样本：{len(phishing)}",
        f"- 正常邮件样本：{len(legitimate)}",
        f"- 总样本数：{len(phishing) + len(legitimate)}",
        "",
        "## 来源构成",
        "",
        "### 钓鱼邮件",
        "",
    ]
    for source_name, count in phish_counts.items():
        lines.append(f"- {source_name}: {count}")
    lines.extend(["", "### 正常邮件", ""])
    for source_name, count in legit_counts.items():
        lines.append(f"- {source_name}: {count}")
    lines.extend(
        [
            "",
            "## 标注与适配说明",
            "",
            "- 所有正常邮件统一标注为 `expected_level = low`。",
            "- 钓鱼邮件按照凭据索取程度、紧迫性、资金风险、物流欺诈和账号接管风险，重新标注为 `expected_level = medium` 或 `high`。",
            "- 这版数据集已经开始覆盖认证失败、显示名仿冒、身份与内容场景不匹配、HTML 表单等新增规则。",
            "- `R008_attachment_risk` 目前无法通过这套文本评估集充分覆盖，因为现有评估链路使用的是文本解析而不是 `.eml` 附件解析。",
            "- 该数据集当前放在 `project_eval_dataset_bundle/` 中，尚未自动替换 `evaluation/datasets/*.json`。",
        ]
    )
    OUTPUT_SOURCES.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build() -> None:
    ensure_inputs_exist()

    public_phishing = []
    public_phishing.extend(
        select_candidates(
            load_csv_rows(PUBLIC_DATASETS["nazario"]["path"]),
            format_nazario,
            TARGET_COUNTS["public_phishing_nazario"],
            "phishing",
        )
    )
    public_phishing.extend(
        select_candidates(
            load_csv_rows(PUBLIC_DATASETS["ceas"]["path"]),
            format_ceas,
            TARGET_COUNTS["public_phishing_ceas"],
            "phishing",
        )
    )
    public_phishing.extend(
        select_candidates(
            load_csv_rows(PUBLIC_DATASETS["phishing_email"]["path"]),
            lambda row: format_public_text(row, phishing=True),
            TARGET_COUNTS["public_phishing_text"],
            "phishing",
        )
    )

    public_legitimate = []
    public_legitimate.extend(
        select_candidates(
            load_csv_rows(PUBLIC_DATASETS["enron"]["path"]),
            format_enron,
            TARGET_COUNTS["public_legitimate_enron"],
            "legitimate",
        )
    )
    public_legitimate.extend(
        select_candidates(
            load_csv_rows(PUBLIC_DATASETS["spamassassin"]["path"]),
            format_spamassassin,
            TARGET_COUNTS["public_legitimate_spamassassin"],
            "legitimate",
        )
    )
    public_legitimate.extend(
        select_candidates(
            load_csv_rows(PUBLIC_DATASETS["phishing_email"]["path"]),
            lambda row: format_public_text(row, phishing=False),
            TARGET_COUNTS["public_legitimate_text"],
            "legitimate",
        )
    )

    supplements = supplemental_samples()
    phishing = public_phishing + supplements["phishing"][: TARGET_COUNTS["supplemental_phishing"]]
    legitimate = public_legitimate + supplements["legitimate"][: TARGET_COUNTS["supplemental_legitimate"]]

    assign_ids(phishing, "proj_phish")
    assign_ids(legitimate, "proj_legit")

    write_dataset(
        OUTPUT_PHISHING,
        "项目专用钓鱼邮件评估集（公开数据子集 + 项目补充样本）",
        phishing,
    )
    write_dataset(
        OUTPUT_LEGITIMATE,
        "项目专用正常邮件评估集（公开数据子集 + 项目补充样本）",
        legitimate,
    )
    write_sources_doc(phishing, legitimate)

    print(
        json.dumps(
            {
                "phishing_samples": len(phishing),
                "legitimate_samples": len(legitimate),
                "total_samples": len(phishing) + len(legitimate),
                "outputs": [
                    str(OUTPUT_PHISHING.name),
                    str(OUTPUT_LEGITIMATE.name),
                    str(OUTPUT_SOURCES.name),
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    build()

"""
models.py - 核心数据模型定义 (V2 更新)
"""
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum
import hashlib
import json


class RiskLevel(str, Enum):
    """风险等级枚举"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Severity(str, Enum):
    """规则严重性枚举"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class EmailSource(str, Enum):
    """邮件来源类型"""
    TEXT = "text"
    EML = "eml"
    IMAP = "imap"


@dataclass
class EmailAddress:
    """邮件地址"""
    name: str = ""
    address: str = ""

    @property
    def domain(self) -> str:
        if '@' in self.address:
            return self.address.split('@')[-1].lower()
        return ""

    def __str__(self) -> str:
        if self.name:
            return f'"{self.name}" <{self.address}>'
        return self.address

    def to_dict(self) -> Dict:
        return {"name": self.name, "address": self.address}


@dataclass
class Link:
    """链接信息"""
    text: str
    url: str
    position: int = 0

    def to_dict(self) -> Dict:
        return {"text": self.text, "url": self.url, "position": self.position}


@dataclass
class Attachment:
    """附件信息"""
    filename: str
    content_type: str
    size: int

    def to_dict(self) -> Dict:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size
        }


@dataclass
class ParsedEmail:
    """解析后的邮件结构"""
    from_addr: EmailAddress = field(default_factory=EmailAddress)
    reply_to: Optional[EmailAddress] = None
    to: List[str] = field(default_factory=list)
    cc: List[str] = field(default_factory=list)
    subject: str = ""
    date: Optional[datetime] = None
    body_text: str = ""
    body_html: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    links: List[Link] = field(default_factory=list)
    attachments: List[Attachment] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "from": self.from_addr.to_dict(),
            "reply_to": self.reply_to.to_dict() if self.reply_to else None,
            "to": self.to,
            "cc": self.cc,
            "subject": self.subject,
            "date": self.date.isoformat() if self.date else None,
            "body_text": self.body_text[:500] + "..." if len(self.body_text) > 500 else self.body_text,
            "links_count": len(self.links),
            "attachments_count": len(self.attachments)
        }


@dataclass
class EmailInput:
    """邮件输入封装"""
    id: str
    source: EmailSource
    raw_text: str
    parsed: ParsedEmail = field(default_factory=ParsedEmail)
    metadata: Dict = field(default_factory=dict)

    @classmethod
    def create(cls, raw_text: str, source: EmailSource = EmailSource.TEXT) -> 'EmailInput':
        email_hash = hashlib.md5(raw_text.encode()).hexdigest()[:8]
        timestamp = datetime.now().strftime('%Y%m%d%H%M%S')
        email_id = f"email_{timestamp}_{email_hash}"
        return cls(id=email_id, source=source, raw_text=raw_text)

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "source": self.source.value,
            "parsed": self.parsed.to_dict(),
            "metadata": self.metadata
        }


@dataclass
class RuleResult:
    """规则检测结果"""
    rule_id: str
    rule_name: str
    triggered: bool
    severity: Severity
    score_contribution: int
    evidence: List[str] = field(default_factory=list)
    description: str = ""

    def to_dict(self) -> Dict:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "triggered": self.triggered,
            "severity": self.severity.value,
            "score_contribution": self.score_contribution,
            "evidence": self.evidence,
            "description": self.description
        }


@dataclass
class SuspiciousSegment:
    """可疑文本片段"""
    text: str
    segment_type: str
    start: int = 0
    end: int = 0

    def to_dict(self) -> Dict:
        return {
            "text": self.text,
            "type": self.segment_type,
            "start": self.start,
            "end": self.end
        }


@dataclass
class SuspiciousLink:
    """可疑链接详情"""
    url: str
    display_text: str
    risk_factors: List[str] = field(default_factory=list)
    risk_score: int = 0

    def to_dict(self) -> Dict:
        return {
            "url": self.url,
            "display_text": self.display_text,
            "risk_factors": self.risk_factors,
            "risk_score": self.risk_score
        }


# ============ V2 新增 ============

@dataclass
class LLMResult:
    """LLM 分析结果"""
    provider: str                           # 提供商 (claude, openai, etc.)
    model: str                              # 模型名称
    risk_score: int                         # LLM 给出的风险评分 0-100
    risk_level: RiskLevel                   # 风险等级
    analysis: str                           # 详细分析文本
    phishing_types: List[str] = field(default_factory=list)    # 识别的钓鱼类型
    reasons: List[str] = field(default_factory=list)           # 风险原因
    confidence: float = 0.0                 # LLM 自评置信度
    tokens_used: int = 0                    # Token 使用量
    latency_ms: int = 0                     # 响应延迟
    error: Optional[str] = None             # 错误信息（如有）

    def to_dict(self) -> Dict:
        return {
            "provider": self.provider,
            "model": self.model,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "analysis": self.analysis,
            "phishing_types": self.phishing_types,
            "reasons": self.reasons,
            "confidence": self.confidence,
            "tokens_used": self.tokens_used,
            "latency_ms": self.latency_ms,
            "error": self.error
        }


@dataclass
class AnalysisSources:
    """分析来源信息"""
    rules_used: bool = True
    llm_used: bool = False
    llm_provider: Optional[str] = None      # V2 新增
    fusion_method: str = "rules_only"       # rules_only, llm_only, weighted_average, max_score

    def to_dict(self) -> Dict:
        return {
            "rules_used": self.rules_used,
            "llm_used": self.llm_used,
            "llm_provider": self.llm_provider,
            "fusion_method": self.fusion_method
        }


@dataclass
class EmailSummary:
    """用于历史记录和列表展示的邮件摘要信息"""
    subject: str = ""
    from_name: str = ""
    from_address: str = ""
    source: str = ""

    def to_dict(self) -> Dict:
        return {
            "subject": self.subject,
            "from_name": self.from_name,
            "from_address": self.from_address,
            "source": self.source,
        }


@dataclass
class AnalysisResult:
    """完整分析结果"""
    id: str
    email_id: str
    timestamp: str
    risk_level: RiskLevel
    risk_score: int
    phishing_types: List[str] = field(default_factory=list)
    analysis_sources: AnalysisSources = field(default_factory=AnalysisSources)
    rule_results: List[RuleResult] = field(default_factory=list)
    llm_result: Optional[LLMResult] = None  # V2 新增
    reasons: List[str] = field(default_factory=list)
    suspicious_segments: List[SuspiciousSegment] = field(default_factory=list)
    suspicious_links: List[SuspiciousLink] = field(default_factory=list)
    rule_errors: List[Dict[str, str]] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    confidence: float = 0.0
    processing_time_ms: int = 0
    email_summary: Optional[EmailSummary] = None

    @classmethod
    def create(cls, email_id: str) -> 'AnalysisResult':
        analysis_id = f"analysis_{datetime.now().strftime('%Y%m%d%H%M%S')}_{email_id[-8:]}"
        return cls(
            id=analysis_id,
            email_id=email_id,
            timestamp=datetime.now().isoformat(),
            risk_level=RiskLevel.LOW,
            risk_score=0
        )

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "email_id": self.email_id,
            "timestamp": self.timestamp,
            "risk_level": self.risk_level.value,
            "risk_score": self.risk_score,
            "phishing_types": self.phishing_types,
            "analysis_sources": self.analysis_sources.to_dict(),
            "rule_results": {
                "total_rules": len(self.rule_results),
                "triggered_rules": sum(1 for r in self.rule_results if r.triggered),
                "details": [r.to_dict() for r in self.rule_results]
            },
            "llm_result": self.llm_result.to_dict() if self.llm_result else None,
            "reasons": self.reasons,
            "suspicious_segments": [s.to_dict() for s in self.suspicious_segments],
            "suspicious_links": [l.to_dict() for l in self.suspicious_links],
            "rule_errors": self.rule_errors,
            "recommendations": self.recommendations,
            "confidence": self.confidence,
            "processing_time_ms": self.processing_time_ms,
            "email_summary": self.email_summary.to_dict() if self.email_summary else None
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

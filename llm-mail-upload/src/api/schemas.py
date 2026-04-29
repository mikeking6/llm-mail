"""
schemas.py - API 数据模型（Pydantic）
"""
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from enum import Enum


class RiskLevelEnum(str, Enum):
    """风险等级"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FusionMethodEnum(str, Enum):
    """融合方法"""
    RULES_ONLY = "rules_only"
    LLM_ONLY = "llm_only"
    WEIGHTED_AVERAGE = "weighted_average"
    MAX_SCORE = "max_score"
    CONSERVATIVE = "conservative"


# ===== 请求模型 =====

class AnalyzeTextRequest(BaseModel):
    """文本分析请求"""
    email_content: str = Field(..., description="邮件原始内容", min_length=10)
    use_llm: bool = Field(default=False, description="是否使用 LLM 分析")
    fusion_method: FusionMethodEnum = Field(
        default=FusionMethodEnum.WEIGHTED_AVERAGE,
        description="融合方法"
    )
    save_history: bool = Field(default=True, description="是否保存到历史记录")

    class Config:
        json_schema_extra = {
            "example": {
                "email_content": "From: security@bank.com\nSubject: Urgent!\n\nClick here...",
                "use_llm": True,
                "fusion_method": "weighted_average",
                "save_history": True
            }
        }


class AnalyzeFileRequest(BaseModel):
    """文件分析请求参数"""
    use_llm: bool = Field(default=False, description="是否使用 LLM 分析")
    fusion_method: FusionMethodEnum = Field(
        default=FusionMethodEnum.WEIGHTED_AVERAGE,
        description="融合方法"
    )
    save_history: bool = Field(default=True, description="是否保存到历史记录")


class EvaluationRunRequest(BaseModel):
    """基础评估请求"""
    use_llm: bool = Field(default=False, description="是否尝试启用 AI 评估")


# ===== 响应模型 =====

class RuleResultResponse(BaseModel):
    """规则结果"""
    rule_id: str
    rule_name: str
    triggered: bool
    severity: str
    score_contribution: int
    evidence: List[str]
    description: str


class LLMResultResponse(BaseModel):
    """LLM 分析结果"""
    provider: str
    model: str
    risk_score: int
    risk_level: str
    analysis: str
    phishing_types: List[str]
    reasons: List[str]
    confidence: float
    tokens_used: int
    latency_ms: int
    error: Optional[str] = None


class SuspiciousLinkResponse(BaseModel):
    """可疑链接"""
    url: str
    display_text: str
    risk_factors: List[str]
    risk_score: int


class EmailSummaryResponse(BaseModel):
    """邮件摘要信息"""
    subject: str = ""
    from_name: str = ""
    from_address: str = ""
    source: str = ""


class AnalysisResponse(BaseModel):
    """分析结果响应"""
    id: str
    email_id: str
    timestamp: str
    risk_level: RiskLevelEnum
    risk_score: int = Field(..., ge=0, le=100)
    phishing_types: List[str]
    analysis_sources: Dict[str, Any]
    rule_results: Dict[str, Any]
    llm_result: Optional[LLMResultResponse] = None
    reasons: List[str]
    suspicious_segments: List[Dict[str, Any]]
    suspicious_links: List[SuspiciousLinkResponse]
    rule_errors: List[Dict[str, str]]
    recommendations: List[str]
    confidence: float
    processing_time_ms: int
    email_summary: Optional[EmailSummaryResponse] = None
    source_file: Optional[str] = None
    imap_info: Optional[Dict[str, Any]] = None


class BatchAnalysisSummaryResponse(BaseModel):
    """批量分析汇总"""
    total_files: int
    processed_files: int
    failed_files: int
    average_score: float
    llm_enabled: bool
    risk_distribution: Dict[str, int]
    generated_at: str


class BatchAnalysisFailureResponse(BaseModel):
    """批量分析失败项"""
    file_name: str
    error: str


class BatchAnalysisResponse(BaseModel):
    """批量分析结果"""
    summary: BatchAnalysisSummaryResponse
    results: List[AnalysisResponse]
    failed_items: List[BatchAnalysisFailureResponse]


class HistoryResponse(BaseModel):
    """历史记录响应"""
    total: int
    limit: int
    offset: int
    records: List[Dict[str, Any]]


class StatisticsResponse(BaseModel):
    """统计信息响应"""
    total_analyses: int
    risk_distribution: Dict[str, int]
    average_score: float
    llm_usage_rate: float


class HealthResponse(BaseModel):
    """健康检查响应"""
    status: str
    version: str
    llm_available: bool
    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_error: Optional[str] = None

class ErrorResponse(BaseModel):
    """错误响应"""
    error: str
    detail: Optional[str] = None


class DeleteResponse(BaseModel):
    """删除响应"""
    success: bool
    message: str


class ClearHistoryResponse(BaseModel):
    """清空历史响应"""
    success: bool
    deleted_count: int


class EvaluationOverviewResponse(BaseModel):
    """评估概览响应"""
    datasets: Dict[str, int]
    llm_runtime: Dict[str, Any]
    reports: Dict[str, Any]


class EvaluationRunResponse(BaseModel):
    """基础评估结果响应"""
    mode: str
    requested_use_llm: bool
    llm_runtime: Dict[str, Any]
    metrics: Dict[str, Any]
    errors: Dict[str, Any]
    report: Dict[str, Any]


class AblationRunResponse(BaseModel):
    """消融实验结果响应"""
    llm_runtime: Dict[str, Any]
    config_count: int
    summary: Dict[str, Any]
    results: List[Dict[str, Any]]
    report: Dict[str, Any]

"""
detector.py - 主检测器 (V5 - 包含元数据提取)
"""
import os
import time
import re
from pathlib import Path
from typing import Dict, List, Tuple, Union, Optional
from urllib.parse import urlparse

from .models import (
    EmailInput, EmailSource, ParsedEmail, AnalysisResult,
    RuleResult, SuspiciousSegment, SuspiciousLink, AnalysisSources, LLMResult, EmailSummary
)
from .parsers import TextEmailParser, EmlParser
from .rules import get_all_rules, BaseRule
from .rules.builtin_rules import normalize_hostname, is_same_or_subdomain
from .scorer import RiskScorer
from .llm.base import BaseLLMAnalyzer
from .llm.factory import create_llm_analyzer
from .fusion import ScoreFusion, FusionMethod


class PhishingDetector:
    """钓鱼邮件检测器"""

    def __init__(
        self,
        rules: Optional[List[BaseRule]] = None,
        llm_analyzer: Optional[BaseLLMAnalyzer] = None,
        use_llm: bool = False,
        fusion_method: FusionMethod = FusionMethod.WEIGHTED_AVERAGE
    ):
        """
        初始化检测器

        Args:
            rules: 自定义规则列表
            llm_analyzer: LLM 分析器，默认使用 Qwen
            use_llm: 是否启用 LLM 分析
            fusion_method: 融合方法
        """
        self.text_parser = TextEmailParser()
        self.eml_parser = EmlParser()
        self.scorer = RiskScorer()
        self.rules = rules or get_all_rules()

        # LLM 相关
        self.use_llm = use_llm
        self.llm_analyzer = llm_analyzer
        self.fusion_method = fusion_method
        self.fusion = ScoreFusion()

        # 如果启用 LLM 但未提供分析器，尝试创建默认的
        if self.use_llm and self.llm_analyzer is None:
            self._init_default_llm()

    def _init_default_llm(self):
        """初始化默认 LLM 分析器（使用 Qwen）"""
        try:
            self.llm_analyzer = create_llm_analyzer()
            if not self.llm_analyzer.is_available():
                print(f"[LLM] {self.llm_analyzer.provider} is unavailable, falling back to rules only mode")
                self.use_llm = False
            else:
                print(f"[LLM] enabled provider={self.llm_analyzer.provider} model={self.llm_analyzer.model}")
        except Exception as e:
            print(f"[LLM] initialization failed: {e}, falling back to rules only mode")
            self.use_llm = False

    def analyze(
        self,
        raw_input: Union[str, bytes],
        source: EmailSource = EmailSource.TEXT,
        use_llm: Optional[bool] = None
    ) -> AnalysisResult:
        """
        分析邮件

        Args:
            raw_input: 邮件原始内容
            source: 邮件来源类型
            use_llm: 是否使用 LLM（覆盖默认设置）

        Returns:
            AnalysisResult: 分析结果
        """
        start_time = time.time()

        # 确定是否使用 LLM
        should_use_llm = use_llm if use_llm is not None else self.use_llm

        # 创建邮件输入对象
        raw_text = raw_input if isinstance(raw_input, str) else raw_input.decode('utf-8', errors='ignore')
        email_input = EmailInput.create(raw_text, source)

        # 解析邮件
        if source == EmailSource.EML or isinstance(raw_input, bytes):
            email_input.parsed = self.eml_parser.parse(raw_input)
        else:
            email_input.parsed = self.text_parser.parse(raw_text)

        # 执行规则检测
        rule_results, rule_errors = self._run_rules(email_input)

        # 计算规则评分
        rule_score, rule_level, rule_types, rule_confidence = self.scorer.calculate(rule_results)

        # LLM 分析（如果启用）
        llm_result = None
        if should_use_llm and self.llm_analyzer and self.llm_analyzer.is_available():
            llm_result = self.llm_analyzer.analyze(email_input)

        # 融合结果
        if llm_result and not llm_result.error:
            final_score, final_level, final_types, final_confidence, fusion_method = self.fusion.fuse(
                rule_score=rule_score,
                rule_level=rule_level,
                rule_types=rule_types,
                rule_confidence=rule_confidence,
                llm_result=llm_result,
                method=self.fusion_method
            )
        else:
            final_score = rule_score
            final_level = rule_level
            final_types = rule_types
            final_confidence = rule_confidence
            fusion_method = FusionMethod.RULES_ONLY.value

        # 构建结果
        result = AnalysisResult.create(email_input.id)
        result.risk_level = final_level
        result.risk_score = final_score
        result.phishing_types = final_types
        result.rule_results = rule_results
        result.llm_result = llm_result
        result.rule_errors = rule_errors

        # 分析来源信息
        result.analysis_sources = AnalysisSources(
            rules_used=True,
            llm_used=(llm_result is not None and llm_result.error is None),
            llm_provider=self.llm_analyzer.provider if llm_result else None,
            fusion_method=fusion_method
        )

        # 合并原因
        result.reasons = self._merge_reasons(rule_results, llm_result)

        result.suspicious_segments = self._extract_segments(email_input, rule_results)
        result.suspicious_links = self._extract_suspicious_links(email_input)
        result.recommendations = self._generate_recommendations(final_level, final_types)
        result.confidence = final_confidence
        result.processing_time_ms = int((time.time() - start_time) * 1000)

        result.email_summary = EmailSummary(
            subject=email_input.parsed.subject or "(无主题)",
            from_name=email_input.parsed.from_addr.name,
            from_address=email_input.parsed.from_addr.address,
            source=source.value,
        )

        return result

    def analyze_file(self, file_path: Union[str, Path], use_llm: Optional[bool] = None) -> AnalysisResult:
        """分析 .eml 文件"""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"文件不存在: {file_path}")

        with open(path, 'rb') as f:
            content = f.read()

        result = self.analyze(content, EmailSource.EML, use_llm=use_llm)
        result.email_id = f"file_{path.name}_{result.email_id}"

        return result

    def _merge_reasons(self, rule_results: List[RuleResult], llm_result: Optional[LLMResult]) -> List[str]:
        """合并规则和 LLM 的原因"""
        reasons = []

        # 规则原因
        templates = {
            'R001_urgency': "邮件使用紧急诱导语言（{evidence}）",
            'R002_suspicious_link': "包含可疑链接: {evidence}",
            'R003_from_reply_mismatch': "发件人与回复地址不一致（{evidence}）",
            'R004_spoofed_brand': "{evidence}",
            'R005_sensitive_request': "试图索取敏感信息（{evidence}）",
            'R006_link_pattern': "链接模式异常: {evidence}",
            'R007_auth_failure': "邮件认证失败（{evidence}）",
            'R008_attachment_risk': "附件存在风险（{evidence}）",
            'R009_html_form': "邮件正文包含可疑 HTML 表单（{evidence}）",
            'R010_display_name_impersonation': "显示名存在仿冒迹象（{evidence}）",
            'R011_identity_content_mismatch': "发件身份与邮件内容场景不匹配（{evidence}）",
        }

        for r in rule_results:
            if r.triggered and r.rule_id in templates:
                evidence_str = '、'.join(r.evidence[:2]) if r.evidence else r.description
                reasons.append(f"[规则] {templates[r.rule_id].format(evidence=evidence_str)}")

        # LLM 原因
        if llm_result and not llm_result.error and llm_result.reasons:
            for reason in llm_result.reasons[:3]:
                reasons.append(f"[AI] {reason}")

        return reasons[:8]

    def _run_rules(self, email_input: EmailInput) -> Tuple[List[RuleResult], List[Dict[str, str]]]:
        """逐条执行规则，单条规则失败时记录错误并继续。"""
        results: List[RuleResult] = []
        errors: List[Dict[str, str]] = []

        for rule in self.rules:
            try:
                results.append(rule.check(email_input))
            except Exception as exc:
                errors.append({
                    "rule_id": getattr(rule, "rule_id", rule.__class__.__name__),
                    "rule_name": getattr(rule, "rule_name", rule.__class__.__name__),
                    "error": str(exc),
                    "status": "skipped",
                })
                results.append(RuleResult(
                    rule_id=getattr(rule, "rule_id", rule.__class__.__name__),
                    rule_name=getattr(rule, "rule_name", rule.__class__.__name__),
                    triggered=False,
                    severity=getattr(rule, "severity"),
                    score_contribution=0,
                    evidence=[],
                    description="规则执行失败，已跳过"
                ))

        return results, errors

    def _extract_segments(self, email: EmailInput, rule_results: List[RuleResult]) -> List[SuspiciousSegment]:
        """提取可疑片段"""
        segments = []
        text = email.parsed.body_text.lower()

        for r in rule_results:
            if r.triggered:
                for evidence in r.evidence[:2]:
                    if isinstance(evidence, str) and len(evidence) > 2:
                        clean = re.sub(r'\[.*?\]', '', evidence).strip()
                        pos = text.find(clean.lower())
                        if pos >= 0:
                            segments.append(SuspiciousSegment(
                                text=clean,
                                segment_type=r.rule_id,
                                start=pos,
                                end=pos + len(clean)
                            ))

        return segments[:10]

    def _extract_suspicious_links(self, email: EmailInput) -> List[SuspiciousLink]:
        """提取可疑链接详情"""
        suspicious = []

        for link in email.parsed.links:
            url = link.url.lower()
            factors = []
            risk = 0

            try:
                parsed = urlparse(url)
                domain = normalize_hostname(url)

                if parsed.scheme == 'http':
                    factors.append("HTTP协议不安全")
                    risk += 15

                if re.match(r'^\d+\.\d+\.\d+\.\d+', domain):
                    factors.append("使用IP地址")
                    risk += 25

                for tld in ['.xyz', '.tk', '.ml', '.top', '.click']:
                    if domain.endswith(tld):
                        factors.append(f"可疑域名后缀")
                        risk += 20
                        break

                for brand in ['amazon', 'paypal', 'apple', 'google', 'microsoft']:
                    if brand in domain and not is_same_or_subdomain(domain, [f'{brand}.com']):
                        factors.append(f"疑似仿冒{brand.upper()}")
                        risk += 30
                        break

            except Exception:
                pass

            if factors:
                suspicious.append(SuspiciousLink(
                    url=link.url,
                    display_text=link.text,
                    risk_factors=factors,
                    risk_score=min(risk, 100)
                ))

        return suspicious

    def _generate_recommendations(self, level, phishing_types: List[str]) -> List[str]:
        """生成处置建议"""
        recs = []

        if level.value == 'high':
            recs.extend([
                "🚫 不要点击邮件中的任何链接",
                "🚫 不要回复或提供任何个人信息",
                "🚫 不要下载或打开附件",
            ])
        elif level.value == 'medium':
            recs.extend([
                "⚠️ 谨慎对待，通过官方渠道验证",
                "⚠️ 不要直接点击链接",
            ])
        else:
            recs.append("ℹ️ 风险较低，但仍需保持警惕")

        if 'credential_theft' in phishing_types:
            recs.append("🔐 如已输入密码，请立即修改")
        if 'brand_impersonation' in phishing_types:
            recs.append("✅ 通过官方网站验证账户")
        if 'malware_delivery' in phishing_types:
            recs.append("🧪 不要打开附件，必要时先使用安全软件扫描")

        if level.value in ['high', 'medium']:
            recs.append("📧 建议举报此邮件")

        return recs[:6]

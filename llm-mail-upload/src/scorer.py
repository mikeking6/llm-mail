"""
scorer.py - 风险评分器
"""
from typing import Dict, List, Tuple
from .models import RuleResult, RiskLevel


class RiskScorer:
    """风险评分计算器"""

    # 风险等级阈值
    RISK_THRESHOLDS = {
        'high': 55,
        'medium': 25,
    }

    def calculate(self, rule_results: List[RuleResult]) -> Tuple[int, RiskLevel, List[str], float]:
        """
        计算综合风险评分

        Args:
            rule_results: 规则检查结果列表

        Returns:
            tuple: (评分, 风险等级, 钓鱼类型列表, 置信度)
        """
        # 基础分数求和
        base_score = sum(r.score_contribution for r in rule_results)

        # 触发规则数量
        triggered_count = sum(1 for r in rule_results if r.triggered)

        # 加权系数
        multiplier = 1.0
        if triggered_count >= 4:
            multiplier = 1.25
        elif triggered_count >= 3:
            multiplier = 1.15

        # 高危规则额外权重
        high_severity_count = sum(
            1 for r in rule_results
            if r.triggered and r.severity.value == 'high'
        )
        if high_severity_count >= 2:
            multiplier *= 1.1

        # 最终分数
        final_score = int(min(base_score * multiplier, 100))

        # 确定风险等级
        if final_score >= self.RISK_THRESHOLDS['high']:
            risk_level = RiskLevel.HIGH
        elif final_score >= self.RISK_THRESHOLDS['medium']:
            risk_level = RiskLevel.MEDIUM
        else:
            risk_level = RiskLevel.LOW

        # 确定钓鱼类型
        phishing_types = self._detect_phishing_types(rule_results)

        # 置信度
        confidence = min(0.4 + (triggered_count * 0.12) + (final_score / 250), 0.95)

        return final_score, risk_level, phishing_types, round(confidence, 2)

    def _detect_phishing_types(self, rule_results: List[RuleResult]) -> List[str]:
        """基于已触发规则和证据判断钓鱼类型。"""
        triggered_map: Dict[str, RuleResult] = {
            result.rule_id: result for result in rule_results if result.triggered
        }
        phishing_types: List[str] = []

        sensitive_result = triggered_map.get('R005_sensitive_request')
        if sensitive_result or triggered_map.get('R009_html_form'):
            phishing_types.append('credential_theft')

        brand_result = triggered_map.get('R004_spoofed_brand')
        link_result = triggered_map.get('R002_suspicious_link')
        if (
            brand_result or
            triggered_map.get('R010_display_name_impersonation') or
            triggered_map.get('R011_identity_content_mismatch') or
            self._contains_brand_impersonation(link_result)
        ):
            phishing_types.append('brand_impersonation')

        if link_result or triggered_map.get('R006_link_pattern'):
            phishing_types.append('link_manipulation')

        if triggered_map.get('R008_attachment_risk'):
            phishing_types.append('malware_delivery')

        if triggered_map.get('R003_from_reply_mismatch'):
            phishing_types.append('reply_hijack')

        return phishing_types

    @staticmethod
    def _contains_brand_impersonation(rule_result: RuleResult | None) -> bool:
        """判断可疑链接证据中是否明确出现品牌仿冒。"""
        if not rule_result:
            return False

        return any('仿冒' in evidence for evidence in rule_result.evidence)

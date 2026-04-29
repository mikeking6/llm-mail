"""
score_fusion.py - 规则与 LLM 结果融合
"""
from enum import Enum
from typing import List, Optional, Tuple
from ..models import RuleResult, LLMResult, RiskLevel


class FusionMethod(str, Enum):
    """融合方法枚举"""
    RULES_ONLY = "rules_only"  # 仅使用规则
    LLM_ONLY = "llm_only"  # 仅使用 LLM
    WEIGHTED_AVERAGE = "weighted_average"  # 加权平均
    MAX_SCORE = "max_score"  # 取最大值
    CONSERVATIVE = "conservative"  # 保守策略（取较高风险）


class ScoreFusion:
    """评分融合器"""

    # 默认权重
    DEFAULT_RULE_WEIGHT = 0.6
    DEFAULT_LLM_WEIGHT = 0.4

    # 风险等级阈值
    RISK_THRESHOLDS = {
        'high': 55,
        'medium': 25,
    }

    def __init__(
            self,
            rule_weight: float = DEFAULT_RULE_WEIGHT,
            llm_weight: float = DEFAULT_LLM_WEIGHT
    ):
        """
        初始化融合器

        Args:
            rule_weight: 规则评分权重
            llm_weight: LLM 评分权重
        """
        # 归一化权重
        total = rule_weight + llm_weight
        self.rule_weight = rule_weight / total
        self.llm_weight = llm_weight / total

    def fuse(
            self,
            rule_score: int,
            rule_level: RiskLevel,
            rule_types: List[str],
            rule_confidence: float,
            llm_result: Optional[LLMResult] = None,
            method: FusionMethod = FusionMethod.WEIGHTED_AVERAGE
    ) -> Tuple[int, RiskLevel, List[str], float, str]:
        """
        融合规则和 LLM 结果

        Args:
            rule_score: 规则评分
            rule_level: 规则风险等级
            rule_types: 规则识别的钓鱼类型
            rule_confidence: 规则置信度
            llm_result: LLM 分析结果（可选）
            method: 融合方法

        Returns:
            tuple: (最终评分, 风险等级, 钓鱼类型, 置信度, 融合方法)
        """
        # 无 LLM 结果或 LLM 出错，使用纯规则
        if llm_result is None or llm_result.error:
            return (
                rule_score,
                rule_level,
                rule_types,
                rule_confidence,
                FusionMethod.RULES_ONLY.value
            )

        # 根据方法融合
        if method == FusionMethod.RULES_ONLY:
            return (
                rule_score,
                rule_level,
                rule_types,
                rule_confidence,
                method.value
            )

        elif method == FusionMethod.LLM_ONLY:
            return (
                llm_result.risk_score,
                llm_result.risk_level,
                llm_result.phishing_types,
                llm_result.confidence,
                method.value
            )

        elif method == FusionMethod.MAX_SCORE:
            if llm_result.risk_score > rule_score:
                final_score = llm_result.risk_score
                types = list(set(rule_types + llm_result.phishing_types))
            else:
                final_score = rule_score
                types = rule_types

            level = self._score_to_level(final_score)
            confidence = max(rule_confidence, llm_result.confidence)

            return (final_score, level, types, confidence, method.value)

        elif method == FusionMethod.CONSERVATIVE:
            # 保守策略：取较高的风险评估
            final_score = max(rule_score, llm_result.risk_score)

            # 风险等级取更严重的
            level_order = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}
            if level_order[llm_result.risk_level] > level_order[rule_level]:
                level = llm_result.risk_level
            else:
                level = rule_level

            # 合并钓鱼类型
            types = list(set(rule_types + llm_result.phishing_types))
            confidence = max(rule_confidence, llm_result.confidence)

            return (final_score, level, types, confidence, method.value)

        else:  # WEIGHTED_AVERAGE
            # 加权平均
            final_score = int(
                rule_score * self.rule_weight +
                llm_result.risk_score * self.llm_weight
            )
            final_score = max(0, min(100, final_score))

            # 确定风险等级
            level = self._score_to_level(final_score)

            # 合并钓鱼类型
            types = list(set(rule_types + llm_result.phishing_types))

            # 融合置信度
            confidence = (
                    rule_confidence * self.rule_weight +
                    llm_result.confidence * self.llm_weight
            )

            return (final_score, level, types, round(confidence, 2), method.value)

    def _score_to_level(self, score: int) -> RiskLevel:
        """分数转风险等级"""
        if score >= self.RISK_THRESHOLDS['high']:
            return RiskLevel.HIGH
        elif score >= self.RISK_THRESHOLDS['medium']:
            return RiskLevel.MEDIUM
        else:
            return RiskLevel.LOW
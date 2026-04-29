"""
base.py - 规则基类
"""
from abc import ABC, abstractmethod
from ..models import EmailInput, RuleResult, Severity


class BaseRule(ABC):
    """检测规则抽象基类"""

    # 子类必须定义这些属性
    rule_id: str = "base_rule"
    rule_name: str = "基础规则"
    severity: Severity = Severity.MEDIUM
    max_score: int = 15

    @abstractmethod
    def check(self, email: EmailInput) -> RuleResult:
        """
        执行规则检查

        Args:
            email: 邮件输入对象

        Returns:
            RuleResult: 检查结果
        """
        pass

    def _create_result(
            self,
            triggered: bool,
            score: int = 0,
            evidence: list = None,
            description: str = ""
    ) -> RuleResult:
        """
        创建规则结果的便捷方法
        """
        return RuleResult(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            triggered=triggered,
            severity=self.severity,
            score_contribution=min(score, self.max_score) if triggered else 0,
            evidence=evidence or [],
            description=description
        )
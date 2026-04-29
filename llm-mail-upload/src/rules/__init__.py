"""
规则引擎模块
"""
from .base import BaseRule
from .builtin_rules import (
    UrgencyLanguageRule,
    SuspiciousLinkRule,
    FromReplyMismatchRule,
    SpoofedBrandRule,
    SensitiveRequestRule,
    AbnormalLinkPatternRule,
    AuthenticationFailureRule,
    AttachmentRiskRule,
    HtmlFormRule,
    DisplayNameImpersonationRule,
    IdentityContentMismatchRule,
    get_all_rules,
)

__all__ = [
    'BaseRule',
    'UrgencyLanguageRule',
    'SuspiciousLinkRule',
    'FromReplyMismatchRule',
    'SpoofedBrandRule',
    'SensitiveRequestRule',
    'AbnormalLinkPatternRule',
    'AuthenticationFailureRule',
    'AttachmentRiskRule',
    'HtmlFormRule',
    'DisplayNameImpersonationRule',
    'IdentityContentMismatchRule',
    'get_all_rules',
]

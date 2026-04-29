#!/usr/bin/env python3
"""
main.py - CLI 入口 (V2 更新：支持 LLM)

使用方法:
    python -m src.main --demo                 # 纯规则模式
    python -m src.main --demo --llm           # 启用 LLM
    python -m src.main --file email.eml --llm # 分析文件 + LLM
    python -m src.main --json --demo --llm    # JSON输出
"""
import argparse
import sys
import os
from pathlib import Path

# 加载环境变量
try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from .detector import PhishingDetector
from .models import AnalysisResult, EmailSource
from .fusion import FusionMethod


def print_result(result: AnalysisResult):
    """彩色终端输出"""

    C = {
        'red': '\033[91m', 'yellow': '\033[93m', 'green': '\033[92m',
        'blue': '\033[94m', 'cyan': '\033[96m', 'bold': '\033[1m', 'reset': '\033[0m'
    }

    level_style = {
        'high': (C['red'], '高风险 🔴'),
        'medium': (C['yellow'], '中风险 🟡'),
        'low': (C['green'], '低风险 🟢')
    }

    color, level_text = level_style[result.risk_level.value]

    print("\n" + "=" * 65)
    print(f"{C['bold']}📧 防钓鱼邮件检测报告 V2{C['reset']}")
    print("=" * 65)

    # 分析来源
    sources = result.analysis_sources
    source_info = []
    if sources.rules_used:
        source_info.append("规则引擎")
    if sources.llm_used:
        source_info.append(f"AI分析({sources.llm_provider})")
    print(f"\n{C['cyan']}分析模式: {' + '.join(source_info)} | 融合策略: {sources.fusion_method}{C['reset']}")

    # 核心结果
    print(f"\n{C['bold']}【检测结果】{C['reset']}")
    print(f"  风险等级: {color}{level_text}{C['reset']}")
    print(f"  风险评分: {color}{result.risk_score}/100{C['reset']}")
    print(f"  置信度:   {result.confidence:.0%}")

    if result.phishing_types:
        type_names = {
            'credential_theft': '凭证窃取', 'brand_impersonation': '品牌仿冒',
            'link_manipulation': '链接欺骗', 'reply_hijack': '回复劫持',
            'urgency_scam': '紧急诈骗', 'financial_fraud': '金融欺诈'
        }
        types_str = ', '.join(type_names.get(t, t) for t in result.phishing_types)
        print(f"  钓鱼类型: {types_str}")

    # 规则检测
    triggered = [r for r in result.rule_results if r.triggered]
    print(f"\n{C['bold']}【规则检测】{C['reset']} ({len(triggered)}/{len(result.rule_results)} 触发)")

    for r in result.rule_results:
        icon = "✅" if r.triggered else "⬜"
        severity_icon = {'high': '🔴', 'medium': '🟡', 'low': '🟢'}[r.severity.value]
        score_str = f" +{r.score_contribution}分" if r.triggered else ""
        print(f"  {icon} {severity_icon} {r.rule_name}{score_str}")
        if r.triggered and r.evidence:
            evidence_str = ', '.join(str(e)[:30] for e in r.evidence[:2])
            print(f"      └─ {evidence_str}")

    # LLM 分析结果
    if result.llm_result:
        llm = result.llm_result
        print(f"\n{C['bold']}【AI 分析】{C['reset']} ({llm.model})")
        if llm.error:
            print(f"  {C['red']}❌ 错误: {llm.error}{C['reset']}")
        else:
            print(f"  AI评分: {llm.risk_score}/100 | 置信度: {llm.confidence:.0%}")
            print(f"  耗时: {llm.latency_ms}ms | Tokens: {llm.tokens_used}")
            if llm.analysis:
                # 截断过长的分析
                analysis = llm.analysis[:200] + "..." if len(llm.analysis) > 200 else llm.analysis
                print(f"  分析: {analysis}")

    # 风险原因
    if result.reasons:
        print(f"\n{C['bold']}【风险原因】{C['reset']}")
        for i, reason in enumerate(result.reasons[:6], 1):
            print(f"  {i}. {reason}")

    # 可疑链接
    if result.suspicious_links:
        print(f"\n{C['bold']}【可疑链接】{C['reset']}")
        for link in result.suspicious_links[:3]:
            url_display = link.url[:50] + "..." if len(link.url) > 50 else link.url
            print(f"  🔗 {url_display}")
            print(f"     风险: {', '.join(link.risk_factors)}")

    # 处置建议
    print(f"\n{C['bold']}【处置建议】{C['reset']}")
    for rec in result.recommendations:
        print(f"  {rec}")

    print("\n" + "-" * 65)
    print(f"总耗时: {result.processing_time_ms}ms | ID: {result.id}")
    print("=" * 65 + "\n")


def get_demo_email() -> str:
    """演示用钓鱼邮件"""
    return """From: "Apple Support" <support@app1e-id-verify.xyz>
Reply-To: recover@apple-secure.tk
To: user@example.com
Subject: Urgent: Your Apple ID has been locked!

Dear Customer,

We detected unauthorized access to your Apple ID. Your account has been LOCKED for security reasons.

⚠️ You must verify your identity within 24 hours or your account will be permanently disabled!

Click here to unlock your account:
http://app1e-id-verify.xyz/unlock?id=user@example.com

You will need to confirm:
- Your Apple ID password
- Credit card information
- Social Security Number

This is your FINAL WARNING. Act immediately!

Sincerely,
Apple Support Team
"""


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='🎣 防钓鱼邮件检测系统 V2 (支持 LLM)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python -m src.main --demo              # 纯规则分析
  python -m src.main --demo --llm        # 规则 + LLM 融合分析
  python -m src.main --file email.eml    # 分析 .eml 文件
  python -m src.main --json --demo       # JSON 格式输出
        """
    )
    parser.add_argument('--demo', action='store_true', help='使用演示邮件')
    parser.add_argument('--file', '-f', type=str, help='.eml 文件路径')
    parser.add_argument('--json', action='store_true', help='JSON 格式输出')
    parser.add_argument('--input', '-i', type=str, help='直接提供邮件文本')

    # V2 新增参数
    parser.add_argument('--llm', action='store_true', help='启用 LLM 分析')
    parser.add_argument('--fusion', type=str, default='weighted_average',
                        choices=['rules_only', 'llm_only', 'weighted_average', 'max_score', 'conservative'],
                        help='融合策略 (默认: weighted_average)')

    args = parser.parse_args()

    # 融合方法映射
    fusion_map = {
        'rules_only': FusionMethod.RULES_ONLY,
        'llm_only': FusionMethod.LLM_ONLY,
        'weighted_average': FusionMethod.WEIGHTED_AVERAGE,
        'max_score': FusionMethod.MAX_SCORE,
        'conservative': FusionMethod.CONSERVATIVE,
    }

    # 初始化检测器
    detector = PhishingDetector(
        use_llm=args.llm,
        fusion_method=fusion_map[args.fusion]
    )

    # 确定输入来源
    if args.demo:
        email_text = get_demo_email()
        source = EmailSource.TEXT
        if not args.json:
            mode = "规则 + LLM 融合" if args.llm else "纯规则"
            print(f"\n📧 使用演示钓鱼邮件 [{mode}模式]...")

    elif args.file:
        file_path = Path(args.file)
        if not file_path.exists():
            print(f"❌ 文件不存在: {args.file}")
            sys.exit(1)

        if not args.json:
            print(f"\n📁 分析文件: {file_path.name}")

        result = detector.analyze_file(file_path)

        if args.json:
            print(result.to_json())
        else:
            print_result(result)
        return

    elif args.input:
        email_text = args.input
        source = EmailSource.TEXT

    elif not sys.stdin.isatty():
        email_text = sys.stdin.read()
        source = EmailSource.TEXT

    else:
        print("=" * 65)
        print("🎣 防钓鱼邮件检测系统 V2")
        if args.llm:
            print("   [LLM 模式已启用]")
        print("=" * 65)
        print("\n请粘贴邮件内容，输入完成后按两次回车:\n")

        lines = []
        empty_count = 0
        while True:
            try:
                line = input()
                if line == "":
                    empty_count += 1
                    if empty_count >= 2:
                        break
                    lines.append(line)
                else:
                    empty_count = 0
                    lines.append(line)
            except EOFError:
                break

        email_text = "\n".join(lines)
        source = EmailSource.TEXT

    if not email_text.strip():
        print("❌ 未提供邮件内容")
        print("💡 提示: 使用 --demo 运行演示，或 --file 分析.eml文件")
        sys.exit(1)

    # 分析
    result = detector.analyze(email_text, source)

    # 输出
    if args.json:
        print(result.to_json())
    else:
        print_result(result)


if __name__ == "__main__":
    main()
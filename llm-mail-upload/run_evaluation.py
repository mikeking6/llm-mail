#!/usr/bin/env python3
"""
run_evaluation.py - 运行评估和消融实验

使用方法:
    python run_evaluation.py                    # 运行基础评估
    python run_evaluation.py --ablation         # 运行消融实验
    python run_evaluation.py --llm              # 评估时启用 LLM
"""
import argparse
from pathlib import Path

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from src.detector import PhishingDetector
from src.llm.config import get_config_value, get_llm_provider
from evaluation.evaluator import Evaluator
from evaluation.ablation import AblationStudy


DATASET_DIR = Path("evaluation/datasets")
PHISHING_PATH = DATASET_DIR / "phishing_samples.json"
LEGITIMATE_PATH = DATASET_DIR / "legitimate_samples.json"
REPORTS_DIR = Path("evaluation/reports")


def get_llm_runtime_status() -> tuple[bool, str]:
    """检查 LLM 在当前运行环境中是否真实可用。"""
    detector = PhishingDetector(use_llm=True)
    analyzer = detector.llm_analyzer

    if analyzer and analyzer.is_available():
        provider = getattr(analyzer, "provider", get_llm_provider())
        model = getattr(analyzer, "model", "unknown")
        return True, f"provider={provider}, model={model}"

    provider = get_llm_provider()
    status = analyzer.get_status() if analyzer and hasattr(analyzer, "get_status") else {}
    reason = status.get("error") or "LLM analyzer unavailable"
    return False, f"provider={provider}, reason={reason}"


def run_basic_evaluation(use_llm: bool = False):
    """运行基础评估。"""
    print("\n" + "=" * 60)
    print("基础评估")
    print("=" * 60)

    if use_llm:
        llm_available, llm_message = get_llm_runtime_status()
        if llm_available:
            print(f"[LLM] 评估将启用 AI: {llm_message}")
        else:
            print(f"[LLM] AI 评估不可用，将自动回退到仅规则: {llm_message}")

    detector = PhishingDetector(use_llm=use_llm)

    # 默认跟随检测器的中风险阈值，避免评测口径与系统分级不一致。
    evaluator = Evaluator(detector)

    metrics = evaluator.evaluate_dataset(
        phishing_path=str(PHISHING_PATH),
        legitimate_path=str(LEGITIMATE_PATH),
        use_llm=use_llm,
        verbose=True,
    )

    errors = evaluator.get_error_analysis()

    false_positives = errors.get("误报_正常邮件判为钓鱼", [])
    if false_positives:
        print("\n误报（正常邮件被判为钓鱼）:")
        for item in false_positives:
            print(f"   - {item['样本ID']}: 分数={item['风险评分']}")

    false_negatives = errors.get("漏报_钓鱼邮件判为正常", [])
    if false_negatives:
        print("\n漏报（钓鱼邮件被判为正常）:")
        for item in false_negatives:
            print(f"   - {item['样本ID']}: 分数={item['风险评分']}")

    if not false_positives and not false_negatives:
        print("\n没有误报和漏报，所有样本判断正确。")

    mode = "llm" if use_llm else "rules"
    report_path = REPORTS_DIR / f"evaluation_{mode}.json"
    evaluator.save_report(str(report_path), metrics)

    return metrics


def run_ablation_study():
    """运行消融实验。"""
    print("\n" + "=" * 60)
    print("消融实验")
    print("=" * 60)

    ablation = AblationStudy(PhishingDetector)

    configs = [
        {
            "name": "仅规则引擎",
            "use_llm": False,
            "fusion_method": "rules_only",
        },
    ]

    provider = get_llm_provider()
    configured_api_key = (
        get_config_value("DASHSCOPE_API_KEY")
        if provider == "qwen"
        else get_config_value("ANTHROPIC_API_KEY")
    )
    llm_available, llm_message = get_llm_runtime_status() if configured_api_key else (
        False,
        f"provider={provider}, reason=API key not configured",
    )

    if llm_available:
        print(f"[LLM] 含 AI 的消融配置已启用: {llm_message}")
        configs.extend(
            [
                {
                    "name": "规则 + LLM（加权平均）",
                    "use_llm": True,
                    "fusion_method": "weighted_average",
                },
                {
                    "name": "仅 LLM",
                    "use_llm": True,
                    "fusion_method": "llm_only",
                },
                {
                    "name": "规则 + LLM（保守策略）",
                    "use_llm": True,
                    "fusion_method": "conservative",
                },
                {
                    "name": "规则 + LLM（最大值）",
                    "use_llm": True,
                    "fusion_method": "max_score",
                },
            ]
        )
    else:
        print(f"[LLM] 跳过含 AI 的消融配置: {llm_message}")

    results = ablation.run(
        phishing_path=str(PHISHING_PATH),
        legitimate_path=str(LEGITIMATE_PATH),
        configs=configs,
        verbose=True,
    )

    report_path = REPORTS_DIR / "ablation_study.json"
    ablation.save_report(str(report_path))

    return results


def main():
    parser = argparse.ArgumentParser(description="运行评估和消融实验")
    parser.add_argument("--ablation", action="store_true", help="运行消融实验")
    parser.add_argument("--llm", action="store_true", help="评估时启用 LLM")

    args = parser.parse_args()

    if not PHISHING_PATH.exists():
        print(f"数据集不存在: {PHISHING_PATH}")
        print("请确保 evaluation/datasets/ 目录下存在测试数据。")
        return

    if not LEGITIMATE_PATH.exists():
        print(f"数据集不存在: {LEGITIMATE_PATH}")
        return

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    if args.ablation:
        run_ablation_study()
    else:
        run_basic_evaluation(use_llm=args.llm)

    print("\n评估完成。")


if __name__ == "__main__":
    main()

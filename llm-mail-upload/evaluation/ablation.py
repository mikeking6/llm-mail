"""
ablation.py - 消融实验
"""
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List
from dataclasses import dataclass

from .evaluator import Evaluator, EvaluationMetrics


@dataclass
class AblationResult:
    """消融实验结果"""
    config_name: str
    use_llm: bool
    fusion_method: str
    metrics: EvaluationMetrics

    def to_dict(self, chinese: bool = True) -> Dict:
        """转换为字典格式"""
        fusion_cn = {
            "rules_only": "仅规则",
            "llm_only": "仅LLM",
            "weighted_average": "加权平均",
            "max_score": "最大值",
            "conservative": "保守策略"
        }

        if chinese:
            return {
                "配置名称": self.config_name,
                "是否使用LLM": "是" if self.use_llm else "否",
                "融合策略": fusion_cn.get(self.fusion_method, self.fusion_method),
                "评估指标": self.metrics.to_dict(chinese=True)
            }
        else:
            return {
                "config_name": self.config_name,
                "use_llm": self.use_llm,
                "fusion_method": self.fusion_method,
                "metrics": self.metrics.to_dict(chinese=False)
            }


class AblationStudy:
    """消融实验"""

    def __init__(self, detector_class):
        """
        初始化消融实验

        Args:
            detector_class: PhishingDetector 类
        """
        self.detector_class = detector_class
        self.results: List[AblationResult] = []

    def run(
        self,
        phishing_path: str,
        legitimate_path: str,
        configs: List[Dict] = None,
        verbose: bool = True
    ) -> List[AblationResult]:
        """运行消融实验"""
        if configs is None:
            configs = [
                {
                    "name": "仅规则引擎",
                    "use_llm": False,
                    "fusion_method": "rules_only"
                },
                {
                    "name": "规则 + LLM (加权平均)",
                    "use_llm": True,
                    "fusion_method": "weighted_average"
                },
                {
                    "name": "仅 LLM",
                    "use_llm": True,
                    "fusion_method": "llm_only"
                },
                {
                    "name": "规则 + LLM (保守策略)",
                    "use_llm": True,
                    "fusion_method": "conservative"
                },
                {
                    "name": "规则 + LLM (最大值)",
                    "use_llm": True,
                    "fusion_method": "max_score"
                }
            ]

        self.results = []

        if verbose:
            print("\n" + "=" * 60)
            print("🔬 消融实验")
            print("=" * 60)
            print(f"配置数量: {len(configs)}")
            print("=" * 60)

        for i, config in enumerate(configs):
            if verbose:
                print(f"\n{'─' * 60}")
                print(f"[{i+1}/{len(configs)}] 配置: {config['name']}")
                print(f"{'─' * 60}")

            from src.fusion import FusionMethod

            fusion_map = {
                "rules_only": FusionMethod.RULES_ONLY,
                "llm_only": FusionMethod.LLM_ONLY,
                "weighted_average": FusionMethod.WEIGHTED_AVERAGE,
                "max_score": FusionMethod.MAX_SCORE,
                "conservative": FusionMethod.CONSERVATIVE,
            }

            detector = self.detector_class(
                use_llm=config["use_llm"],
                fusion_method=fusion_map.get(config["fusion_method"], FusionMethod.RULES_ONLY)
            )

            evaluator = Evaluator(detector)
            metrics = evaluator.evaluate_dataset(
                phishing_path=phishing_path,
                legitimate_path=legitimate_path,
                use_llm=config["use_llm"],
                verbose=verbose
            )

            result = AblationResult(
                config_name=config["name"],
                use_llm=config["use_llm"],
                fusion_method=config["fusion_method"],
                metrics=metrics
            )
            self.results.append(result)

        if verbose:
            self._print_comparison()

        return self.results

    def _print_comparison(self):
        """打印对比结果"""
        print("\n" + "=" * 80)
        print("📊 消融实验对比结果")
        print("=" * 80)

        print(f"{'配置':<25} {'准确率':>10} {'等级准确率':>12} {'精确率':>10} {'召回率':>10} {'F1':>10} {'耗时(ms)':>10}")
        print("-" * 80)

        for r in self.results:
            m = r.metrics
            print(f"{r.config_name:<25} "
                  f"{m.accuracy:>9.2%} "
                  f"{m.level_accuracy:>11.2%} "
                  f"{m.precision:>9.2%} "
                  f"{m.recall:>9.2%} "
                  f"{m.f1_score:>10.4f} "
                  f"{m.avg_processing_time_ms:>9.1f}")

        print("=" * 80)

        best_f1 = max(self.results, key=lambda x: x.metrics.f1_score)
        best_speed = min(self.results, key=lambda x: x.metrics.avg_processing_time_ms)

        print(f"\n🏆 最佳 F1 分数: {best_f1.config_name} ({best_f1.metrics.f1_score:.4f})")
        print(f"⚡ 最快速度: {best_speed.config_name} ({best_speed.metrics.avg_processing_time_ms:.1f}ms)")

    def save_report(self, output_path: str):
        """保存消融实验报告（中文）"""
        # 找出最佳配置
        best_accuracy = max(self.results, key=lambda x: x.metrics.accuracy)
        best_level_accuracy = max(self.results, key=lambda x: x.metrics.level_accuracy)
        best_f1 = max(self.results, key=lambda x: x.metrics.f1_score)
        best_speed = min(self.results, key=lambda x: x.metrics.avg_processing_time_ms)

        report = {
            "报告信息": {
                "生成时间": datetime.now().strftime("%Y年%m月%d日 %H:%M:%S"),
                "实验类型": "消融实验",
                "测试配置数": len(self.results)
            },
            "实验摘要": {
                "最佳准确率": {
                    "配置": best_accuracy.config_name,
                    "准确率": f"{best_accuracy.metrics.accuracy:.2%}"
                },
                "最佳等级准确率": {
                    "配置": best_level_accuracy.config_name,
                    "等级准确率": f"{best_level_accuracy.metrics.level_accuracy:.2%}"
                },
                "最佳F1分数": {
                    "配置": best_f1.config_name,
                    "F1分数": round(best_f1.metrics.f1_score, 4)
                },
                "最快速度": {
                    "配置": best_speed.config_name,
                    "平均耗时": f"{best_speed.metrics.avg_processing_time_ms:.1f}ms"
                }
            },
            "对比表格": [
                {
                    "配置": r.config_name,
                    "准确率": f"{r.metrics.accuracy:.2%}",
                    "等级准确率": f"{r.metrics.level_accuracy:.2%}",
                    "精确率": f"{r.metrics.precision:.2%}",
                    "召回率": f"{r.metrics.recall:.2%}",
                    "F1分数": round(r.metrics.f1_score, 4),
                    "平均耗时": f"{r.metrics.avg_processing_time_ms:.1f}ms"
                }
                for r in self.results
            ],
            "详细结果": [r.to_dict(chinese=True) for r in self.results]
        }

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        with open(path, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        print(f"\n📄 消融实验报告已保存: {output_path}")

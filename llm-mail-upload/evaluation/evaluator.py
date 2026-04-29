"""
evaluator.py - 模型评估器
"""
import json
import time
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from datetime import datetime


@dataclass
class EvaluationMetrics:
    """评估指标"""
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    level_accuracy: float = 0.0
    true_positives: int = 0
    true_negatives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    total_samples: int = 0
    total_level_samples: int = 0
    correct_level_predictions: int = 0
    avg_score_phishing: float = 0.0
    avg_score_legitimate: float = 0.0
    avg_processing_time_ms: float = 0.0

    def to_dict(self, chinese: bool = True) -> Dict:
        """转换为字典格式"""
        if chinese:
            return {
                "准确率": f"{self.accuracy:.2%}",
                "精确率": f"{self.precision:.2%}",
                "召回率": f"{self.recall:.2%}",
                "F1分数": round(self.f1_score, 4),
                "风险等级准确率": f"{self.level_accuracy:.2%}",
                "混淆矩阵": {
                    "真阳性_正确识别钓鱼": self.true_positives,
                    "真阴性_正确识别正常": self.true_negatives,
                    "假阳性_误报": self.false_positives,
                    "假阴性_漏报": self.false_negatives
                },
                "总样本数": self.total_samples,
                "等级标注样本数": self.total_level_samples,
                "等级预测正确数": self.correct_level_predictions,
                "钓鱼邮件平均分": round(self.avg_score_phishing, 2),
                "正常邮件平均分": round(self.avg_score_legitimate, 2),
                "平均处理时间_毫秒": round(self.avg_processing_time_ms, 2)
            }
        else:
            return {
                "accuracy": round(self.accuracy, 4),
                "precision": round(self.precision, 4),
                "recall": round(self.recall, 4),
                "f1_score": round(self.f1_score, 4),
                "level_accuracy": round(self.level_accuracy, 4),
                "confusion_matrix": {
                    "true_positives": self.true_positives,
                    "true_negatives": self.true_negatives,
                    "false_positives": self.false_positives,
                    "false_negatives": self.false_negatives
                },
                "total_samples": self.total_samples,
                "total_level_samples": self.total_level_samples,
                "correct_level_predictions": self.correct_level_predictions,
                "avg_score_phishing": round(self.avg_score_phishing, 2),
                "avg_score_legitimate": round(self.avg_score_legitimate, 2),
                "avg_processing_time_ms": round(self.avg_processing_time_ms, 2)
            }


@dataclass
class SampleResult:
    """单个样本的评估结果"""
    sample_id: str
    label: str
    predicted: str
    expected_level: Optional[str]
    risk_level: str
    level_correct: Optional[bool]
    risk_score: int
    correct: bool
    processing_time_ms: int
    triggered_rules: List[str] = field(default_factory=list)

    def to_dict(self, chinese: bool = True) -> Dict:
        """转换为字典格式"""
        # 标签中文映射
        label_cn = {"phishing": "钓鱼邮件", "legitimate": "正常邮件"}
        level_cn = {"high": "高风险", "medium": "中风险", "low": "低风险"}

        if chinese:
            return {
                "样本ID": self.sample_id,
                "真实标签": label_cn.get(self.label, self.label),
                "预测标签": label_cn.get(self.predicted, self.predicted),
                "期望风险等级": level_cn.get(self.expected_level, self.expected_level) if self.expected_level else "未标注",
                "风险等级": level_cn.get(self.risk_level, self.risk_level),
                "风险等级正确": (
                    "未标注"
                    if self.level_correct is None
                    else ("是" if self.level_correct else "否")
                ),
                "风险评分": self.risk_score,
                "判断正确": "是" if self.correct else "否",
                "处理时间_毫秒": self.processing_time_ms,
                "触发规则": self.triggered_rules
            }
        else:
            return {
                "sample_id": self.sample_id,
                "label": self.label,
                "predicted": self.predicted,
                "expected_level": self.expected_level,
                "risk_level": self.risk_level,
                "level_correct": self.level_correct,
                "risk_score": self.risk_score,
                "correct": self.correct,
                "processing_time_ms": self.processing_time_ms,
                "triggered_rules": self.triggered_rules
            }


class Evaluator:
    """模型评估器"""

    # 风险等级到标签的映射
    LEVEL_TO_LABEL = {
        "high": "phishing",
        "medium": "phishing",
        "low": "legitimate"
    }

    # 规则名称中文映射
    RULE_NAMES_CN = {
        "R001_urgency": "紧急诱导语言检测",
        "R002_suspicious_link": "可疑链接检测",
        "R003_from_reply_mismatch": "发件人与回复地址不一致",
        "R004_spoofed_brand": "品牌仿冒检测",
        "R005_sensitive_request": "敏感信息索取检测",
        "R006_link_pattern": "链接模式异常检测",
        "R007_auth_failure": "邮件认证失败检测",
        "R008_attachment_risk": "附件风险检测",
        "R009_html_form": "HTML 表单检测",
        "R010_display_name_impersonation": "显示名仿冒检测",
        "R011_identity_content_mismatch": "身份与内容场景不匹配检测",
    }

    def __init__(self, detector, threshold: Optional[int] = None):
        """
        初始化评估器

        Args:
            detector: PhishingDetector 实例
            threshold: 判定为钓鱼的分数阈值；未提供时跟随检测器的中风险阈值
        """
        self.detector = detector
        if threshold is None:
            scorer_thresholds = getattr(getattr(detector, "scorer", None), "RISK_THRESHOLDS", {})
            threshold = scorer_thresholds.get("medium", 25)
        self.threshold = int(threshold)
        self.results: List[SampleResult] = []

    def _get_mode_label(self, use_llm: bool) -> str:
        """返回当前评估模式的可读名称。"""
        if not use_llm:
            return "仅规则"

        analyzer = getattr(self.detector, "llm_analyzer", None)
        llm_available = bool(analyzer and analyzer.is_available())
        if not llm_available:
            return "仅规则（AI不可用，已回退）"

        fusion_method = getattr(self.detector, "fusion_method", None)
        fusion_value = getattr(fusion_method, "value", fusion_method)
        mode_map = {
            "rules_only": "仅规则",
            "llm_only": "仅 LLM",
            "weighted_average": "规则 + LLM（加权平均）",
            "max_score": "规则 + LLM（最大值）",
            "conservative": "规则 + LLM（保守策略）",
        }
        return mode_map.get(str(fusion_value), "规则 + LLM")

    def load_dataset(self, dataset_path: str) -> List[Dict]:
        """加载数据集"""
        path = Path(dataset_path)
        if not path.exists():
            raise FileNotFoundError(f"数据集不存在: {dataset_path}")

        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)

        return data.get("samples", [])

    def evaluate_sample(self, sample: Dict, use_llm: bool = False) -> SampleResult:
        """评估单个样本"""
        start_time = time.time()

        result = self.detector.analyze(
            raw_input=sample["content"],
            use_llm=use_llm
        )

        processing_time = int((time.time() - start_time) * 1000)

        if result.risk_score >= self.threshold:
            predicted = "phishing"
        else:
            predicted = "legitimate"

        expected_level = sample.get("expected_level")
        level_correct = None if expected_level is None else (result.risk_level.value == expected_level)

        triggered_rules = [
            self.RULE_NAMES_CN.get(r.rule_id, r.rule_id)
            for r in result.rule_results if r.triggered
        ]

        return SampleResult(
            sample_id=sample["id"],
            label=sample["label"],
            predicted=predicted,
            expected_level=expected_level,
            risk_level=result.risk_level.value,
            level_correct=level_correct,
            risk_score=result.risk_score,
            correct=(predicted == sample["label"]),
            processing_time_ms=processing_time,
            triggered_rules=triggered_rules
        )

    def evaluate_dataset(
        self,
        phishing_path: str,
        legitimate_path: str,
        use_llm: bool = False,
        verbose: bool = True
    ) -> EvaluationMetrics:
        """评估整个数据集"""
        self.results = []

        phishing_samples = self.load_dataset(phishing_path)
        legitimate_samples = self.load_dataset(legitimate_path)

        all_samples = phishing_samples + legitimate_samples
        total = len(all_samples)

        if verbose:
            mode = self._get_mode_label(use_llm)
            print(f"\n📊 开始评估 [{mode}模式]")
            print(f"   钓鱼样本: {len(phishing_samples)}")
            print(f"   正常样本: {len(legitimate_samples)}")
            print(f"   总计: {total}")
            print(f"   判定阈值: {self.threshold}")
            print("-" * 50)

        for i, sample in enumerate(all_samples):
            result = self.evaluate_sample(sample, use_llm=use_llm)
            self.results.append(result)

            if verbose:
                icon = "✅" if result.correct else "❌"
                label_cn = "钓鱼" if result.label == "phishing" else "正常"
                pred_cn = "钓鱼" if result.predicted == "phishing" else "正常"
                level_suffix = ""
                if result.expected_level is not None:
                    level_status = "✓" if result.level_correct else "✗"
                    level_suffix = (
                        f", 等级={result.risk_level}/{result.expected_level} {level_status}"
                    )
                print(f"  [{i+1}/{total}] {icon} {result.sample_id}: "
                      f"真实={label_cn}, 预测={pred_cn}, "
                      f"分数={result.risk_score}{level_suffix}")

        metrics = self._calculate_metrics()

        if verbose:
            print("-" * 50)
            self._print_metrics(metrics)

        return metrics

    def _calculate_metrics(self) -> EvaluationMetrics:
        """计算评估指标"""
        metrics = EvaluationMetrics()
        metrics.total_samples = len(self.results)

        if metrics.total_samples == 0:
            return metrics

        phishing_scores = []
        legitimate_scores = []
        total_time = 0

        for r in self.results:
            total_time += r.processing_time_ms

            if r.label == "phishing":
                phishing_scores.append(r.risk_score)
                if r.predicted == "phishing":
                    metrics.true_positives += 1
                else:
                    metrics.false_negatives += 1
            else:
                legitimate_scores.append(r.risk_score)
                if r.predicted == "legitimate":
                    metrics.true_negatives += 1
                else:
                    metrics.false_positives += 1

            if r.expected_level is not None:
                metrics.total_level_samples += 1
                if r.level_correct:
                    metrics.correct_level_predictions += 1

        tp, tn = metrics.true_positives, metrics.true_negatives
        fp, fn = metrics.false_positives, metrics.false_negatives

        metrics.accuracy = (tp + tn) / metrics.total_samples

        if tp + fp > 0:
            metrics.precision = tp / (tp + fp)

        if tp + fn > 0:
            metrics.recall = tp / (tp + fn)

        if metrics.precision + metrics.recall > 0:
            metrics.f1_score = 2 * (metrics.precision * metrics.recall) / (metrics.precision + metrics.recall)

        if phishing_scores:
            metrics.avg_score_phishing = sum(phishing_scores) / len(phishing_scores)
        if legitimate_scores:
            metrics.avg_score_legitimate = sum(legitimate_scores) / len(legitimate_scores)

        if metrics.total_level_samples > 0:
            metrics.level_accuracy = metrics.correct_level_predictions / metrics.total_level_samples

        metrics.avg_processing_time_ms = total_time / metrics.total_samples

        return metrics

    def _print_metrics(self, metrics: EvaluationMetrics):
        """打印评估指标"""
        print(f"\n📈 评估结果")
        print("=" * 50)
        print(f"  准确率 (Accuracy):  {metrics.accuracy:.2%}")
        print(f"  精确率 (Precision): {metrics.precision:.2%}")
        print(f"  召回率 (Recall):    {metrics.recall:.2%}")
        print(f"  F1 分数:            {metrics.f1_score:.4f}")
        if metrics.total_level_samples > 0:
            print(f"  等级准确率:          {metrics.level_accuracy:.2%}")
        print()
        print("  混淆矩阵:")
        print(f"    真阳性 (正确识别钓鱼): {metrics.true_positives:3d}")
        print(f"    真阴性 (正确识别正常): {metrics.true_negatives:3d}")
        print(f"    假阳性 (误报):         {metrics.false_positives:3d}")
        print(f"    假阴性 (漏报):         {metrics.false_negatives:3d}")
        print()
        print(f"  钓鱼邮件平均分: {metrics.avg_score_phishing:.1f}")
        print(f"  正常邮件平均分: {metrics.avg_score_legitimate:.1f}")
        print(f"  平均处理时间:   {metrics.avg_processing_time_ms:.1f}ms")
        print("=" * 50)

    def get_error_analysis(self) -> Dict:
        """获取错误分析"""
        errors = {
            "误报_正常邮件判为钓鱼": [],
            "漏报_钓鱼邮件判为正常": [],
            "等级误差_风险等级与期望不符": []
        }

        for r in self.results:
            if not r.correct:
                error_info = {
                    "样本ID": r.sample_id,
                    "真实标签": "钓鱼邮件" if r.label == "phishing" else "正常邮件",
                    "预测标签": "钓鱼邮件" if r.predicted == "phishing" else "正常邮件",
                    "风险评分": r.risk_score,
                    "触发规则": r.triggered_rules
                }

                if r.label == "legitimate" and r.predicted == "phishing":
                    errors["误报_正常邮件判为钓鱼"].append(error_info)
                elif r.label == "phishing" and r.predicted == "legitimate":
                    errors["漏报_钓鱼邮件判为正常"].append(error_info)

            if r.expected_level is not None and not r.level_correct:
                errors["等级误差_风险等级与期望不符"].append({
                    "样本ID": r.sample_id,
                    "真实标签": "钓鱼邮件" if r.label == "phishing" else "正常邮件",
                    "期望风险等级": r.expected_level,
                    "预测风险等级": r.risk_level,
                    "风险评分": r.risk_score,
                    "触发规则": r.triggered_rules
                })

        return errors

    def save_report(self, output_path: str, metrics: EvaluationMetrics):
        """保存评估报告（中文）"""
        report = {
            "报告信息": {
                "生成时间": datetime.now().strftime("%Y年%m月%d日 %H:%M:%S"),
                "评估类型": "钓鱼邮件检测模型评估",
                "判定阈值": f"{self.threshold}分"
            },
            "评估指标": metrics.to_dict(chinese=True),
            "错误分析": self.get_error_analysis(),
            "详细结果": [r.to_dict(chinese=True) for r in self.results]
        }

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        with open(path, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        print(f"\n📄 报告已保存: {output_path}")

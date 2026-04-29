"""
routes.py - API 路由定义
"""
import json
import traceback
from datetime import datetime
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Optional, List, Dict, Any

from fastapi import APIRouter, HTTPException, UploadFile, File, Query, Form
from fastapi.concurrency import run_in_threadpool

from .schemas import (
    AnalyzeTextRequest,
    AnalysisResponse,
    BatchAnalysisResponse,
    HistoryResponse,
    StatisticsResponse,
    HealthResponse,
    DeleteResponse,
    ClearHistoryResponse,
    FusionMethodEnum,
    EvaluationRunRequest,
    EvaluationOverviewResponse,
    EvaluationRunResponse,
    AblationRunResponse,
)
from ..detector import PhishingDetector
from ..models import EmailSource
from ..fusion import FusionMethod
from ..storage.sqlite_store import SQLiteStore
from ..connectors import IMAPConnector
from evaluation.evaluator import Evaluator
from evaluation.ablation import AblationStudy


router = APIRouter()
store = SQLiteStore()
_detector: Optional[PhishingDetector] = None

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DATASET_DIR = PROJECT_ROOT / "evaluation" / "datasets"
REPORTS_DIR = PROJECT_ROOT / "evaluation" / "reports"
PHISHING_PATH = DATASET_DIR / "phishing_samples.json"
LEGITIMATE_PATH = DATASET_DIR / "legitimate_samples.json"
LLM_RUNTIME_CACHE_TTL_SECONDS = 300.0
_LLM_RUNTIME_CACHE_LOCK = Lock()
_LLM_RUNTIME_CACHE: Dict[str, Any] = {
    "status": None,
    "timestamp": 0.0,
}


def _legacy_get_detector_singleton() -> PhishingDetector:
    """获取检测器实例。"""
    global _detector
    if _detector is None:
        _detector = PhishingDetector(use_llm=False)
    return _detector


def get_detector(
    *,
    use_llm: bool = False,
    fusion_method: FusionMethod = FusionMethod.WEIGHTED_AVERAGE,
) -> PhishingDetector:
    """Create an isolated detector instance for each request."""
    return PhishingDetector(use_llm=use_llm, fusion_method=fusion_method)


def get_fusion_method(method: FusionMethodEnum) -> FusionMethod:
    """转换融合方法枚举。"""
    mapping = {
        FusionMethodEnum.RULES_ONLY: FusionMethod.RULES_ONLY,
        FusionMethodEnum.LLM_ONLY: FusionMethod.LLM_ONLY,
        FusionMethodEnum.WEIGHTED_AVERAGE: FusionMethod.WEIGHTED_AVERAGE,
        FusionMethodEnum.MAX_SCORE: FusionMethod.MAX_SCORE,
        FusionMethodEnum.CONSERVATIVE: FusionMethod.CONSERVATIVE,
    }
    return mapping[method]


def validate_fusion_method(use_llm: bool, fusion_method: FusionMethodEnum):
    """校验融合策略与 AI 开关是否匹配。"""
    if fusion_method == FusionMethodEnum.LLM_ONLY and not use_llm:
        raise HTTPException(status_code=400, detail="“仅 LLM” 融合策略需要启用 AI 分析")


def _ensure_evaluation_assets() -> None:
    """确保评估数据集存在。"""
    missing = [str(path) for path in (PHISHING_PATH, LEGITIMATE_PATH) if not path.exists()]
    if missing:
        raise FileNotFoundError(f"评估数据集不存在: {', '.join(missing)}")


def _dataset_sample_count(path: Path) -> int:
    """读取数据集样本数。"""
    try:
        with open(path, "r", encoding="utf-8") as file:
            data = json.load(file)
        return len(data.get("samples", []))
    except Exception:
        return 0


def _parse_percent(value: Any) -> Optional[float]:
    """将百分数字符串解析为小数。"""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value)

    text = str(value).strip()
    if text.endswith("%"):
        try:
            return round(float(text[:-1]) / 100, 4)
        except ValueError:
            return None

    try:
        return float(text)
    except ValueError:
        return None


def _parse_milliseconds(value: Any) -> Optional[float]:
    """将毫秒数或带 ms 后缀的字符串解析为浮点毫秒。"""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value)

    text = str(value).strip().lower()
    if text.endswith("ms"):
        text = text[:-2].strip()

    try:
        return float(text)
    except ValueError:
        return None


def _get_report_meta(path: Path) -> Dict[str, Any]:
    """返回报告文件元信息。"""
    return {
        "exists": path.exists(),
        "path": str(path),
        "updated_at": datetime.fromtimestamp(path.stat().st_mtime).isoformat() if path.exists() else None,
    }


def _get_llm_runtime_status() -> Dict[str, Any]:
    """检查当前运行环境中的 LLM 可用性。"""
    status: Dict[str, Any] = {
        "available": False,
        "provider": None,
        "model": None,
        "error": None,
    }

    try:
        detector = PhishingDetector(use_llm=True)
        analyzer = detector.llm_analyzer
        if not analyzer:
            status["error"] = "LLM analyzer unavailable"
            return status

        status["provider"] = getattr(analyzer, "provider", None)
        status["model"] = getattr(analyzer, "model", None)
        status["available"] = analyzer.is_available()

        if hasattr(analyzer, "get_status"):
            analyzer_status = analyzer.get_status()
            status["error"] = analyzer_status.get("error")
        elif not status["available"]:
            status["error"] = "LLM analyzer unavailable"
    except Exception as exc:
        status["error"] = str(exc)

    return status


def get_cached_llm_runtime_status(*, force_refresh: bool = False) -> Dict[str, Any]:
    """Return a short-lived cached LLM runtime status for UI-facing endpoints."""
    with _LLM_RUNTIME_CACHE_LOCK:
        cached_status = _LLM_RUNTIME_CACHE["status"]
        cached_timestamp = _LLM_RUNTIME_CACHE["timestamp"]

    if (
        not force_refresh
        and cached_status is not None
        and monotonic() - cached_timestamp < LLM_RUNTIME_CACHE_TTL_SECONDS
    ):
        return dict(cached_status)

    status = _get_llm_runtime_status()

    with _LLM_RUNTIME_CACHE_LOCK:
        _LLM_RUNTIME_CACHE["status"] = dict(status)
        _LLM_RUNTIME_CACHE["timestamp"] = monotonic()

    return dict(status)


def invalidate_llm_runtime_status_cache() -> None:
    """Clear the cached LLM runtime status."""
    with _LLM_RUNTIME_CACHE_LOCK:
        _LLM_RUNTIME_CACHE["status"] = None
        _LLM_RUNTIME_CACHE["timestamp"] = 0.0


def _read_basic_report_summary(path: Path) -> Dict[str, Any]:
    """读取基础评估报告摘要。"""
    meta = _get_report_meta(path)
    if not meta["exists"]:
        meta["metrics"] = None
        meta["error_counts"] = None
        return meta

    try:
        with open(path, "r", encoding="utf-8") as file:
            report = json.load(file)
        metrics = report.get("评估指标", {})
        errors = report.get("错误分析", {})
        meta["metrics"] = {
            "accuracy": _parse_percent(metrics.get("准确率")),
            "precision": _parse_percent(metrics.get("精确率")),
            "recall": _parse_percent(metrics.get("召回率")),
            "f1_score": metrics.get("F1分数"),
            "level_accuracy": _parse_percent(metrics.get("风险等级准确率")),
            "avg_processing_time_ms": _parse_milliseconds(metrics.get("平均处理时间_毫秒")),
        }
        meta["error_counts"] = {
            "false_positives": len(errors.get("误报_正常邮件判为钓鱼", [])),
            "false_negatives": len(errors.get("漏报_钓鱼邮件判为正常", [])),
            "level_mismatches": len(errors.get("等级误差_风险等级与期望不符", [])),
        }
    except Exception as exc:
        meta["metrics"] = None
        meta["error"] = str(exc)

    return meta


def _read_ablation_report_summary(path: Path) -> Dict[str, Any]:
    """读取消融实验报告摘要。"""
    meta = _get_report_meta(path)
    if not meta["exists"]:
        meta["summary"] = None
        meta["results"] = []
        return meta

    try:
        with open(path, "r", encoding="utf-8") as file:
            report = json.load(file)
        comparison_rows = report.get("对比表格", [])
        meta["summary"] = report.get("实验摘要", {})
        meta["results"] = [
            {
                "config_name": row.get("配置"),
                "accuracy": _parse_percent(row.get("准确率")),
                "level_accuracy": _parse_percent(row.get("等级准确率")),
                "precision": _parse_percent(row.get("精确率")),
                "recall": _parse_percent(row.get("召回率")),
                "f1_score": row.get("F1分数"),
                "avg_processing_time_ms": _parse_milliseconds(row.get("平均耗时")),
            }
            for row in comparison_rows
        ]
    except Exception as exc:
        meta["summary"] = None
        meta["results"] = []
        meta["error"] = str(exc)

    return meta


def _build_evaluation_overview() -> Dict[str, Any]:
    """构造评估实验页初始化数据。"""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    return {
        "datasets": {
            "phishing_samples": _dataset_sample_count(PHISHING_PATH),
            "legitimate_samples": _dataset_sample_count(LEGITIMATE_PATH),
        },
        "llm_runtime": get_cached_llm_runtime_status(),
        "reports": {
            "rules": _read_basic_report_summary(REPORTS_DIR / "evaluation_rules.json"),
            "llm": _read_basic_report_summary(REPORTS_DIR / "evaluation_llm.json"),
            "ablation": _read_ablation_report_summary(REPORTS_DIR / "ablation_study.json"),
        },
    }


def _run_basic_evaluation(use_llm: bool) -> Dict[str, Any]:
    """运行基础评估。"""
    _ensure_evaluation_assets()
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    llm_runtime = get_cached_llm_runtime_status(force_refresh=True)
    detector = PhishingDetector(use_llm=use_llm)
    evaluator = Evaluator(detector)
    metrics = evaluator.evaluate_dataset(
        phishing_path=str(PHISHING_PATH),
        legitimate_path=str(LEGITIMATE_PATH),
        use_llm=use_llm,
        verbose=False,
    )
    errors = evaluator.get_error_analysis()

    mode = evaluator._get_mode_label(use_llm)
    report_path = REPORTS_DIR / f"evaluation_{'llm' if use_llm else 'rules'}.json"
    evaluator.save_report(str(report_path), metrics)

    return {
        "mode": mode,
        "requested_use_llm": use_llm,
        "llm_runtime": llm_runtime,
        "metrics": metrics.to_dict(chinese=False),
        "errors": errors,
        "report": _get_report_meta(report_path),
    }


def _run_ablation_experiment() -> Dict[str, Any]:
    """运行消融实验。"""
    _ensure_evaluation_assets()
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    llm_runtime = get_cached_llm_runtime_status(force_refresh=True)
    configs = [
        {
            "name": "仅规则引擎",
            "use_llm": False,
            "fusion_method": "rules_only",
        }
    ]
    if llm_runtime["available"]:
        configs.extend([
            {"name": "规则 + LLM（加权平均）", "use_llm": True, "fusion_method": "weighted_average"},
            {"name": "仅 LLM", "use_llm": True, "fusion_method": "llm_only"},
            {"name": "规则 + LLM（保守策略）", "use_llm": True, "fusion_method": "conservative"},
            {"name": "规则 + LLM（最大值）", "use_llm": True, "fusion_method": "max_score"},
        ])

    ablation = AblationStudy(PhishingDetector)
    results = ablation.run(
        phishing_path=str(PHISHING_PATH),
        legitimate_path=str(LEGITIMATE_PATH),
        configs=configs,
        verbose=False,
    )

    report_path = REPORTS_DIR / "ablation_study.json"
    ablation.save_report(str(report_path))

    normalized_results = [
        {
            "config_name": item.config_name,
            "use_llm": item.use_llm,
            "fusion_method": item.fusion_method,
            "metrics": item.metrics.to_dict(chinese=False),
        }
        for item in results
    ]

    best_accuracy = max(normalized_results, key=lambda item: item["metrics"]["accuracy"])
    best_level_accuracy = max(normalized_results, key=lambda item: item["metrics"].get("level_accuracy", 0))
    best_f1 = max(normalized_results, key=lambda item: item["metrics"]["f1_score"])
    best_speed = min(normalized_results, key=lambda item: item["metrics"]["avg_processing_time_ms"])

    return {
        "llm_runtime": llm_runtime,
        "config_count": len(normalized_results),
        "summary": {
            "best_accuracy": {
                "config_name": best_accuracy["config_name"],
                "value": best_accuracy["metrics"]["accuracy"],
            },
            "best_level_accuracy": {
                "config_name": best_level_accuracy["config_name"],
                "value": best_level_accuracy["metrics"].get("level_accuracy", 0),
            },
            "best_f1": {
                "config_name": best_f1["config_name"],
                "value": best_f1["metrics"]["f1_score"],
            },
            "best_speed": {
                "config_name": best_speed["config_name"],
                "value": best_speed["metrics"]["avg_processing_time_ms"],
            },
        },
        "results": normalized_results,
        "report": _get_report_meta(report_path),
    }


@router.get("/health", response_model=HealthResponse, summary="健康检查")
async def health_check():
    """健康检查接口。"""
    llm_status = get_cached_llm_runtime_status()

    return {
        "status": "healthy",
        "version": "5.0.0",
        "llm_available": llm_status["available"],
        "llm_provider": llm_status["provider"],
        "llm_model": llm_status["model"],
        "llm_error": llm_status["error"],
    }


def _analyze_eml_upload(
    *,
    file_name: str,
    content: bytes,
    use_llm: bool,
    save_history: bool,
    detector,
) -> Dict[str, Any]:
    """Analyze one uploaded .eml file and return its serialized result."""
    result = detector.analyze(
        raw_input=content,
        source=EmailSource.EML,
        use_llm=use_llm,
    )

    result_dict = result.to_dict()
    result_dict["source_file"] = file_name

    if save_history:
        store.save_analysis(result_dict)

    return result_dict


def _build_batch_summary(
    *,
    total_files: int,
    processed_results: List[Dict[str, Any]],
    failed_items: List[Dict[str, str]],
    use_llm: bool,
) -> Dict[str, Any]:
    """Build a lightweight batch summary for the UI."""
    risk_distribution = {"high": 0, "medium": 0, "low": 0}
    for item in processed_results:
        level = item.get("risk_level", "low")
        if level in risk_distribution:
            risk_distribution[level] += 1

    average_score = 0.0
    if processed_results:
        average_score = round(
            sum(item.get("risk_score", 0) for item in processed_results) / len(processed_results),
            1,
        )

    return {
        "total_files": total_files,
        "processed_files": len(processed_results),
        "failed_files": len(failed_items),
        "average_score": average_score,
        "llm_enabled": use_llm,
        "risk_distribution": risk_distribution,
        "generated_at": datetime.now().isoformat(),
    }


@router.post("/analyze", response_model=AnalysisResponse, summary="分析邮件文本")
async def analyze_email(request: AnalyzeTextRequest):
    """分析邮件文本。"""
    try:
        validate_fusion_method(request.use_llm, request.fusion_method)

        detector = get_detector(
            use_llm=request.use_llm,
            fusion_method=get_fusion_method(request.fusion_method),
        )

        result = detector.analyze(
            raw_input=request.email_content,
            source=EmailSource.TEXT,
            use_llm=request.use_llm,
        )

        result_dict = result.to_dict()
        if request.save_history:
            store.save_analysis(result_dict)

        return result_dict
    except HTTPException:
        raise
    except Exception as exc:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(exc))


@router.post("/analyze/file", response_model=AnalysisResponse, summary="分析邮件文件")
async def analyze_file(
    file: UploadFile = File(..., description="邮件文件（.eml 格式）"),
    use_llm: bool = Query(default=False, description="是否使用 LLM"),
    fusion_method: FusionMethodEnum = Query(default=FusionMethodEnum.WEIGHTED_AVERAGE),
    save_history: bool = Query(default=True),
):
    """分析上传的邮件文件。"""
    try:
        if not (file.filename or "").lower().endswith(".eml"):
            raise HTTPException(status_code=400, detail="仅支持 .eml 格式文件")

        validate_fusion_method(use_llm, fusion_method)

        content = await file.read()

        detector = get_detector(
            use_llm=use_llm,
            fusion_method=get_fusion_method(fusion_method),
        )

        return _analyze_eml_upload(
            file_name=file.filename,
            content=content,
            use_llm=use_llm,
            save_history=save_history,
            detector=detector,
        )
    except HTTPException:
        raise
    except Exception as exc:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(exc))


@router.post("/analyze/batch", response_model=BatchAnalysisResponse, summary="批量分析邮件文件")
async def analyze_batch(
    files: List[UploadFile] = File(..., description="一个或多个 .eml 文件"),
    use_llm: bool = Query(default=False, description="是否启用 LLM"),
    fusion_method: FusionMethodEnum = Query(default=FusionMethodEnum.WEIGHTED_AVERAGE),
    save_history: bool = Query(default=True),
):
    """批量分析上传的 .eml 文件。"""
    try:
        if not files:
            raise HTTPException(status_code=400, detail="请至少上传一个 .eml 文件")

        validate_fusion_method(use_llm, fusion_method)

        detector = get_detector(
            use_llm=use_llm,
            fusion_method=get_fusion_method(fusion_method),
        )
        results: List[Dict[str, Any]] = []
        failed_items: List[Dict[str, str]] = []

        for file in files:
            file_name = file.filename or "unnamed.eml"
            if not file_name.lower().endswith(".eml"):
                failed_items.append({"file_name": file_name, "error": "仅支持 .eml 格式文件"})
                continue

            try:
                content = await file.read()
                results.append(
                    _analyze_eml_upload(
                        file_name=file_name,
                        content=content,
                        use_llm=use_llm,
                        save_history=save_history,
                        detector=detector,
                    )
                )
            except Exception as exc:
                failed_items.append({"file_name": file_name, "error": str(exc)})

        return {
            "summary": _build_batch_summary(
                total_files=len(files),
                processed_results=results,
                failed_items=failed_items,
                use_llm=use_llm,
            ),
            "results": results,
            "failed_items": failed_items,
        }
    except HTTPException:
        raise
    except Exception as exc:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(exc))


@router.post("/imap/connect", summary="测试 IMAP 连接")
async def imap_connect(
    host: str = Form(..., description="IMAP 服务器地址"),
    port: int = Form(default=993, description="端口号"),
    username: str = Form(..., description="用户名/邮箱"),
    password: str = Form(..., description="密码/授权码"),
):
    """测试 IMAP 邮箱连接。"""
    try:
        connector = IMAPConnector(host=host, port=port, username=username, password=password)

        if connector.connect():
            folders = connector.list_folders()
            inbox_count = connector.get_email_count("INBOX")
            connector.disconnect()
            return {
                "success": True,
                "message": "连接成功",
                "folders": folders,
                "inbox_count": inbox_count,
            }

        raise HTTPException(status_code=401, detail="连接失败，请检查账号密码")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"连接错误: {str(exc)}")


@router.post("/imap/scan", summary="扫描邮箱邮件")
async def imap_scan(
    host: str = Form(...),
    port: int = Form(default=993),
    username: str = Form(...),
    password: str = Form(...),
    folder: str = Form(default="INBOX", description="邮件文件夹"),
    limit: int = Form(default=10, ge=1, le=50, description="扫描数量"),
    use_llm: bool = Form(default=False),
    fusion_method: FusionMethodEnum = Form(default=FusionMethodEnum.WEIGHTED_AVERAGE),
    save_history: bool = Form(default=True),
):
    """扫描邮箱中的邮件并分析。"""
    try:
        validate_fusion_method(use_llm, fusion_method)

        connector = IMAPConnector(host=host, port=port, username=username, password=password)
        if not connector.connect():
            raise HTTPException(status_code=401, detail="连接失败")

        detector = get_detector(
            use_llm=use_llm,
            fusion_method=get_fusion_method(fusion_method),
        )
        results = []

        try:
            for email_obj in connector.fetch_emails(folder=folder, limit=limit):
                analysis = detector.analyze(
                    raw_input=email_obj.raw_content,
                    source=EmailSource.IMAP,
                    use_llm=use_llm,
                )

                result_dict = analysis.to_dict()
                result_dict["imap_info"] = {
                    "uid": email_obj.uid,
                    "folder": email_obj.folder,
                    "subject": email_obj.subject,
                    "from": f"{email_obj.from_name} <{email_obj.from_addr}>",
                    "date": email_obj.date.isoformat() if email_obj.date else None,
                }

                if save_history:
                    store.save_analysis(result_dict)

                results.append(result_dict)
        finally:
            connector.disconnect()

        high_risk = sum(1 for item in results if item["risk_level"] == "high")
        medium_risk = sum(1 for item in results if item["risk_level"] == "medium")
        low_risk = sum(1 for item in results if item["risk_level"] == "low")

        return {
            "success": True,
            "total_scanned": len(results),
            "summary": {
                "high_risk": high_risk,
                "medium_risk": medium_risk,
                "low_risk": low_risk,
            },
            "results": results,
        }
    except HTTPException:
        raise
    except Exception as exc:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(exc))


@router.get("/history", response_model=HistoryResponse, summary="获取分析历史")
async def get_history(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    risk_level: Optional[str] = Query(default=None),
):
    """获取分析历史。"""
    return store.get_history(limit=limit, offset=offset, risk_level=risk_level)


@router.get("/history/{analysis_id}", response_model=AnalysisResponse, summary="获取单条记录")
async def get_analysis(analysis_id: str):
    """获取单条分析记录。"""
    record = store.get_analysis(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="记录不存在")
    return record


@router.delete("/history/{analysis_id}", response_model=DeleteResponse, summary="删除记录")
async def delete_analysis(analysis_id: str):
    """删除分析记录。"""
    success = store.delete_analysis(analysis_id)
    if not success:
        raise HTTPException(status_code=404, detail="记录不存在")
    return DeleteResponse(success=True, message="删除成功")


@router.delete("/history", response_model=ClearHistoryResponse, summary="清空历史")
async def clear_history():
    """清空所有历史记录。"""
    count = store.clear_history()
    return ClearHistoryResponse(success=True, deleted_count=count)


@router.get("/statistics", response_model=StatisticsResponse, summary="获取统计信息")
async def get_statistics():
    """获取统计信息。"""
    return store.get_statistics()


@router.get("/evaluation/overview", response_model=EvaluationOverviewResponse, summary="获取评估实验概览")
async def get_evaluation_overview():
    """获取评估实验页初始化数据。"""
    try:
        return await run_in_threadpool(_build_evaluation_overview)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@router.post("/evaluation/run", response_model=EvaluationRunResponse, summary="运行基础评估")
async def run_evaluation(request: EvaluationRunRequest):
    """运行基础评估。"""
    try:
        return await run_in_threadpool(_run_basic_evaluation, request.use_llm)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(exc))


@router.post("/evaluation/ablation", response_model=AblationRunResponse, summary="运行消融实验")
async def run_ablation():
    """运行消融实验。"""
    try:
        return await run_in_threadpool(_run_ablation_experiment)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(exc))

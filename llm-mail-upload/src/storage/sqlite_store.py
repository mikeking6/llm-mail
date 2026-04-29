"""
sqlite_store.py - SQLite 数据库存储
"""
import sqlite3
import json
import os
import sys
from pathlib import Path
from datetime import datetime
from typing import List, Optional, Dict, Any
from threading import Lock


def get_data_dir() -> Path:
    """获取数据目录"""
    if getattr(sys, 'frozen', False):
        # 打包后：数据存在 exe 同级目录
        base = Path(sys.executable).parent
    else:
        # 开发环境：项目根目录
        base = Path(__file__).resolve().parent.parent.parent

    data_dir = base / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


class SQLiteStore:
    """SQLite 数据库存储管理器"""

    def __init__(self, db_path: str = None):
        """
        初始化存储

        Args:
            db_path: 数据库文件路径（可选）
        """
        if db_path:
            self.db_path = Path(db_path)
        else:
            self.db_path = get_data_dir() / "history.db"

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()
        self._init_db()

    def _conn(self):
        """获取数据库连接"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row  # 让查询结果可以通过列名访问
        return conn

    def _init_db(self):
        """初始化数据库表结构"""
        with self._conn() as conn:
            conn.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_id TEXT UNIQUE,
                email_id TEXT,
                timestamp TEXT,

                risk_level TEXT,
                risk_score INTEGER,
                confidence REAL,

                source TEXT,
                subject TEXT,
                from_name TEXT,
                from_address TEXT,

                source_file TEXT,
                imap_uid INTEGER,
                imap_folder TEXT,
                llm_used INTEGER NOT NULL DEFAULT 0,

                summary TEXT,
                result_json TEXT,

                stored_at TEXT
            )
            """)
            self._ensure_llm_used_column(conn)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON analyses(timestamp)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_risk_level ON analyses(risk_level)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_llm_used ON analyses(llm_used)")
            conn.commit()

    def _ensure_llm_used_column(self, conn) -> None:
        """Add and backfill llm_used for databases created by older versions."""
        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(analyses)").fetchall()
        }
        if "llm_used" in columns:
            return

        conn.execute("ALTER TABLE analyses ADD COLUMN llm_used INTEGER NOT NULL DEFAULT 0")
        rows = conn.execute("SELECT analysis_id, result_json FROM analyses").fetchall()
        for row in rows:
            llm_used = self._extract_llm_used_from_json(row["result_json"])
            conn.execute(
                "UPDATE analyses SET llm_used = ? WHERE analysis_id = ?",
                (1 if llm_used else 0, row["analysis_id"]),
            )

    @staticmethod
    def _extract_llm_used(result: Dict[str, Any]) -> bool:
        """Return whether a serialized analysis result used a successful LLM result."""
        analysis_sources = result.get("analysis_sources") or {}
        llm_used = analysis_sources.get("llm_used")
        if llm_used is not None:
            return bool(llm_used)

        llm_result = result.get("llm_result") or {}
        return bool(llm_result) and not llm_result.get("error")

    @classmethod
    def _extract_llm_used_from_json(cls, raw_result: str) -> bool:
        try:
            result = json.loads(raw_result)
        except (TypeError, json.JSONDecodeError):
            return False

        return cls._extract_llm_used(result)

    @staticmethod
    def _normalize_analysis_record(record: Dict[str, Any]) -> Dict[str, Any]:
        """Backfill fields that may be missing in older stored records."""
        normalized = dict(record)
        normalized.setdefault("phishing_types", [])
        normalized.setdefault("analysis_sources", {
            "rules_used": True,
            "llm_used": False,
            "llm_provider": None,
            "fusion_method": "rules_only",
        })
        normalized.setdefault("rule_results", {
            "total_rules": 0,
            "triggered_rules": 0,
            "details": [],
        })
        normalized.setdefault("reasons", [])
        normalized.setdefault("suspicious_segments", [])
        normalized.setdefault("suspicious_links", [])
        normalized.setdefault("rule_errors", [])
        normalized.setdefault("recommendations", [])
        normalized.setdefault("confidence", 0.0)
        normalized.setdefault("processing_time_ms", 0)
        return normalized

    def save_analysis(self, result: Dict[str, Any]) -> str:
        """
        保存分析结果

        Args:
            result: 分析结果字典

        Returns:
            str: 分析 ID
        """
        analysis_id = result.get("id")
        email_id = result.get("email_id")
        timestamp = result.get("timestamp")
        risk_level = result.get("risk_level")
        risk_score = result.get("risk_score")
        confidence = result.get("confidence", 0.0)
        llm_used = 1 if self._extract_llm_used(result) else 0

        # ─── 提取关键展示字段 ───

        # 1. 尝试从 email_summary 获取（detector.py 新增的）
        summary_info = result.get("email_summary", {})

        # 2. 备选：从 parsed 结构或 imap_info 获取
        parsed = result.get("parsed", {})
        parsed_from = parsed.get("from", {})
        imap_info = result.get("imap_info", {})

        # 提取 Subject
        subject = (
                summary_info.get("subject") or
                parsed.get("subject") or
                imap_info.get("subject") or
                ""
        )

        # 提取 From Name / Address
        from_name = (
                summary_info.get("from_name") or
                parsed_from.get("name") or
                ""
        )
        from_address = (
                summary_info.get("from_address") or
                parsed_from.get("address") or
                # 如果是 IMAP 扫描结果，from 可能是 "Name <addr>" 格式的字符串
                imap_info.get("from") or
                ""
        )

        # 如果从 IMAP 拿到的 from 是完整字符串，尝试拆分一下
        if not from_name and not from_address and imap_info.get("from"):
            raw_from = imap_info.get("from", "")
            if "<" in raw_from and ">" in raw_from:
                parts = raw_from.split("<", 1)
                from_name = parts[0].strip().strip('"')
                from_address = parts[1].strip().strip(">")
            else:
                from_address = raw_from

        # 提取 Source
        source = (
                summary_info.get("source") or
                result.get("analysis_sources", {}).get("source") or
                ""
        )
        # 如果还是空的，尝试推断
        if not source:
            if "imap_info" in result:
                source = "imap"
            elif "source_file" in result:
                source = "eml"
            else:
                source = "text"

        source_file = result.get("source_file")
        imap_uid = imap_info.get("uid")
        imap_folder = imap_info.get("folder")

        # 摘要：取 reasons 第 1 条
        reasons = result.get("reasons") or []
        summary = reasons[0][:120] if reasons else ""

        stored_at = datetime.now().isoformat()
        result_json = json.dumps(result, ensure_ascii=False)

        with self._lock, self._conn() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO analyses (
                    analysis_id, email_id, timestamp,
                    risk_level, risk_score, confidence,
                    source, subject, from_name, from_address,
                    source_file, imap_uid, imap_folder, llm_used,
                    summary, result_json, stored_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                analysis_id, email_id, timestamp,
                risk_level, risk_score, confidence,
                source, subject, from_name, from_address,
                source_file, imap_uid, imap_folder, llm_used,
                summary, result_json, stored_at
            ))
            conn.commit()

        return analysis_id

    def get_analysis(self, analysis_id: str) -> Optional[Dict[str, Any]]:
        """获取单条分析记录"""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT result_json FROM analyses WHERE analysis_id = ?",
                (analysis_id,)
            ).fetchone()
            if not row:
                return None
            return self._normalize_analysis_record(json.loads(row["result_json"]))

    def get_history(self, limit: int = 50, offset: int = 0, risk_level: Optional[str] = None) -> Dict[str, Any]:
        """获取历史记录列表"""
        where = ""
        params: List[Any] = []
        if risk_level:
            where = "WHERE risk_level = ?"
            params.append(risk_level)

        with self._conn() as conn:
            total = conn.execute(f"SELECT COUNT(*) as c FROM analyses {where}", params).fetchone()["c"]

            # 这里的查询字段要包含 subject, from_name 等
            rows = conn.execute(f"""
                SELECT analysis_id, timestamp, risk_level, risk_score, confidence,
                       source, subject, from_name, from_address, source_file, imap_uid, imap_folder, summary
                FROM analyses
                {where}
                ORDER BY timestamp DESC
                LIMIT ? OFFSET ?
            """, params + [limit, offset]).fetchall()

            records = [dict(r) for r in rows]

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "records": records
        }

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        with self._conn() as conn:
            total = conn.execute("SELECT COUNT(*) as c FROM analyses").fetchone()["c"]
            if total == 0:
                return {
                    "total_analyses": 0,
                    "risk_distribution": {"high": 0, "medium": 0, "low": 0},
                    "average_score": 0,
                    "llm_usage_rate": 0
                }

            dist_rows = conn.execute("""
                SELECT risk_level, COUNT(*) as c
                FROM analyses
                GROUP BY risk_level
            """).fetchall()
            dist = {"high": 0, "medium": 0, "low": 0}
            for r in dist_rows:
                dist[r["risk_level"]] = r["c"]

            avg_score = conn.execute("SELECT AVG(risk_score) as a FROM analyses").fetchone()["a"] or 0
            llm_used_count = conn.execute("SELECT COALESCE(SUM(llm_used), 0) as c FROM analyses").fetchone()["c"] or 0

            return {
                "total_analyses": total,
                "risk_distribution": dist,
                "average_score": round(avg_score, 1),
                "llm_usage_rate": round(llm_used_count * 100 / total, 1)
            }

    def delete_analysis(self, analysis_id: str) -> bool:
        """删除单条记录"""
        with self._lock, self._conn() as conn:
            cur = conn.execute("DELETE FROM analyses WHERE analysis_id = ?", (analysis_id,))
            conn.commit()
            return cur.rowcount > 0

    def clear_history(self) -> int:
        """清空历史记录"""
        with self._lock, self._conn() as conn:
            cur = conn.execute("DELETE FROM analyses")
            conn.commit()
            return cur.rowcount

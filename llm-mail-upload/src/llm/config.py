"""
LLM 提供商的共享配置辅助函数。
"""
import os
import sys
from collections import OrderedDict
from functools import lru_cache
from pathlib import Path
from typing import Dict, Optional


LLM_PROVIDER_LABELS = {
    "openai_compatible": "OpenAI-compatible / 自定义接口",
    "claude": "Claude / Anthropic 接口",
}

LLM_PROVIDER_FIELDS = {
    "openai_compatible": {
        "api_key": "OPENAI_COMPAT_API_KEY",
        "model": "OPENAI_COMPAT_MODEL",
        "base_url": "OPENAI_COMPAT_BASE_URL",
    },
    "claude": {
        "api_key": "ANTHROPIC_API_KEY",
        "model": "CLAUDE_MODEL",
        "base_url": "CLAUDE_BASE_URL",
    },
}

LLM_PROVIDER_LEGACY_FIELDS = {
    "openai_compatible": {
        "api_key": ["DASHSCOPE_API_KEY"],
        "model": ["QWEN_MODEL"],
        "base_url": ["QWEN_BASE_URL"],
    }
}

LLM_PROVIDER_DEFAULTS = {
    "openai_compatible": {
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4o-mini",
    },
    "claude": {
        "base_url": "",
        "model": "claude-3-5-haiku-latest",
    },
}


def get_env_file_path() -> Path:
    """获取源码模式和打包模式共用的运行时 `.env` 路径。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent / ".env"
    return Path(__file__).resolve().parent.parent.parent / ".env"


@lru_cache(maxsize=1)
def load_env_file() -> Dict[str, str]:
    """在不依赖 `python-dotenv` 的情况下解析项目 `.env` 文件。"""
    env_path = get_env_file_path()
    values: Dict[str, str] = {}

    if not env_path.exists():
        return values

    try:
        with open(env_path, "r", encoding="utf-8") as file:
            for raw_line in file:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue

                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
    except Exception as exc:
        print(f"[LLM] failed to read .env: {exc}")

    return values


def get_config_value(key: str, default: Optional[str] = None) -> Optional[str]:
    """优先从环境变量读取配置，读不到时再回退到 `.env` 文件。"""
    value = os.getenv(key)
    if value not in (None, ""):
        return value
    return load_env_file().get(key, default)


def normalize_provider_name(provider: str) -> str:
    """将用户输入或环境变量中的提供商名称规范化为内部键名。"""
    normalized = provider.strip().lower()
    if normalized in {"dashscope", "qwen"}:
        return "openai_compatible"
    if normalized == "anthropic":
        return "claude"
    return normalized


def get_llm_provider(default: str = "openai_compatible") -> str:
    """以规范化形式返回当前配置的提供商名称。"""
    provider = get_config_value("LLM_PROVIDER", default) or default
    return normalize_provider_name(provider)


def clear_config_cache() -> None:
    """在设置更新后清除缓存的 `.env` 内容。"""
    load_env_file.cache_clear()


def list_supported_providers() -> list[str]:
    """返回本地设置界面支持的提供商列表。"""
    return list(LLM_PROVIDER_FIELDS.keys())


def get_provider_field_map(provider: str) -> Dict[str, str]:
    """返回所选提供商对应的环境变量键映射。"""
    normalized = normalize_provider_name(provider)
    if normalized not in LLM_PROVIDER_FIELDS:
        raise ValueError(f"Unsupported LLM provider: {provider}")
    return LLM_PROVIDER_FIELDS[normalized]


def get_provider_field_value(provider: str, field: str, default: str = "") -> str:
    """优先读取新键，缺失时自动回退到兼容旧键。"""
    field_map = get_provider_field_map(provider)
    value = get_config_value(field_map[field], "")
    if value not in (None, ""):
        return value

    legacy_keys = LLM_PROVIDER_LEGACY_FIELDS.get(provider, {}).get(field, [])
    for legacy_key in legacy_keys:
        legacy_value = get_config_value(legacy_key, "")
        if legacy_value not in (None, ""):
            return legacy_value

    return default


def get_llm_config_snapshot() -> Dict[str, object]:
    """返回应用当前使用的 LLM 配置快照。"""
    provider = get_llm_provider()
    defaults = LLM_PROVIDER_DEFAULTS[provider]
    api_key = get_provider_field_value(provider, "api_key", "")
    model = get_provider_field_value(provider, "model", defaults["model"]) or defaults["model"]
    base_url = get_provider_field_value(provider, "base_url", defaults["base_url"]) or defaults["base_url"]

    return {
        "provider": provider,
        "provider_label": LLM_PROVIDER_LABELS[provider],
        "api_key_configured": bool(api_key),
        "api_key_hint": mask_secret(api_key),
        "model": model,
        "base_url": base_url,
        "supported_providers": [
            {"value": name, "label": LLM_PROVIDER_LABELS[name]}
            for name in list_supported_providers()
        ],
    }


def mask_secret(value: str) -> str:
    """返回适合展示的密钥掩码文本。"""
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def write_env_values(updates: Dict[str, str]) -> None:
    """将更新后的配置写回运行时 `.env` 文件。"""
    env_path = get_env_file_path()
    env_path.parent.mkdir(parents=True, exist_ok=True)

    existing_lines: list[str] = []
    if env_path.exists():
        existing_lines = env_path.read_text(encoding="utf-8").splitlines()

    pending = OrderedDict(updates)
    new_lines: list[str] = []

    for line in existing_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            new_lines.append(line)
            continue

        key = line.split("=", 1)[0].strip()
        if key in pending:
            new_lines.append(f"{key}={pending.pop(key)}")
        else:
            new_lines.append(line)

    for key, value in pending.items():
        new_lines.append(f"{key}={value}")

    env_path.write_text("\n".join(new_lines).rstrip() + "\n", encoding="utf-8")

    for key, value in updates.items():
        os.environ[key] = value

    clear_config_cache()

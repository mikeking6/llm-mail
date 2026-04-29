"""
Routes for reading and updating editable LLM settings from the web UI.
"""
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .routes import get_cached_llm_runtime_status, invalidate_llm_runtime_status_cache
from ..llm.config import (
    LLM_PROVIDER_DEFAULTS,
    get_llm_config_snapshot,
    get_provider_field_value,
    get_provider_field_map,
    list_supported_providers,
    normalize_provider_name,
    write_env_values,
)
from ..llm.factory import create_llm_analyzer


router = APIRouter()


class SupportedProviderOption(BaseModel):
    """为设置用户界面提供了受支持的提供程序元数据。"""

    value: str
    label: str


class LLMConfigResponse(BaseModel):
    """当前可编辑的LLM配置."""

    provider: str
    provider_label: str
    base_url: str
    model: str
    api_key_configured: bool
    api_key_hint: str
    supported_providers: list[SupportedProviderOption]
    llm_available: Optional[bool] = None
    llm_error: Optional[str] = None


class UpdateLLMConfigRequest(BaseModel):
    """从Web UI保存LLM设置的请求正文."""

    provider: str = Field(..., description="LLM provider")
    base_url: str = Field(default="", description="Base URL for API access")
    model: str = Field(..., min_length=1, description="Model name")
    api_key: str = Field(default="", description="API key, leave blank to keep the current one")


def _build_config_response(*, force_refresh: bool = False) -> LLMConfigResponse:
    """返回当前配置以及分析器的健康状态."""
    snapshot = get_llm_config_snapshot()
    llm_status = get_cached_llm_runtime_status(force_refresh=force_refresh)

    return LLMConfigResponse(
        provider=snapshot["provider"],
        provider_label=snapshot["provider_label"],
        base_url=snapshot["base_url"],
        model=snapshot["model"],
        api_key_configured=bool(snapshot["api_key_configured"]),
        api_key_hint=str(snapshot["api_key_hint"]),
        supported_providers=[
            SupportedProviderOption(**item) for item in snapshot["supported_providers"]
        ],
        llm_available=llm_status["available"],
        llm_error=llm_status["error"],
    )


@router.get("/llm/config", response_model=LLMConfigResponse, summary="Get editable LLM settings")
async def get_llm_config():
    """返回网页设置面板中显示的当前大型语言模型（LLM）配置."""
    return _build_config_response()


@router.put("/llm/config", response_model=LLMConfigResponse, summary="Save editable LLM settings")
async def update_llm_config(request: UpdateLLMConfigRequest):
    """保留网络提交的大型语言模型（LLM）设置，并立即应用."""
    provider = normalize_provider_name(request.provider)
    if provider not in list_supported_providers():
        supported = ", ".join(list_supported_providers())
        raise HTTPException(status_code=400, detail=f"Unsupported provider: {provider}. Supported: {supported}")

    field_map = get_provider_field_map(provider)
    defaults = LLM_PROVIDER_DEFAULTS[provider]

    current_api_key = get_provider_field_value(provider, "api_key", "")
    api_key = request.api_key.strip() or current_api_key
    if not api_key:
        raise HTTPException(status_code=400, detail="Please provide an API key for the selected provider")

    updates = {
        "LLM_PROVIDER": provider,
        field_map["api_key"]: api_key,
        field_map["model"]: request.model.strip(),
        field_map["base_url"]: request.base_url.strip() or defaults["base_url"],
    }
    write_env_values(updates)

    try:
        create_llm_analyzer(provider)
    except Exception as exc:
        invalidate_llm_runtime_status_cache()
        raise HTTPException(status_code=500, detail=f"Failed to apply the new LLM settings: {exc}") from exc

    return _build_config_response(force_refresh=True)

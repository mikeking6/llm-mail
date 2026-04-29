"""
app.py - FastAPI 应用 (修复打包路径)
"""
import os
import sys
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
from contextlib import asynccontextmanager

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from .llm_settings import router as llm_settings_router
from .routes import router, get_cached_llm_runtime_status


def get_resource_path(relative_path: str) -> Path:
    """
    获取资源文件的绝对路径（兼容开发环境和打包后环境）
    """
    if getattr(sys, 'frozen', False):
        # 打包后运行
        # PyInstaller 会将资源解压到 sys._MEIPASS
        if hasattr(sys, '_MEIPASS'):
            base_path = Path(sys._MEIPASS)
        else:
            base_path = Path(sys.executable).parent
    else:
        # 开发环境
        base_path = Path(__file__).resolve().parent.parent.parent

    return base_path / relative_path


# 获取各目录路径
WEB_DIR = get_resource_path("web")
DATA_DIR = get_resource_path("data")

# 打包后数据目录需要在 exe 同级目录，而不是临时目录
if getattr(sys, 'frozen', False):
    DATA_DIR = Path(sys.executable).parent / "data"

# 确保数据目录存在
DATA_DIR.mkdir(parents=True, exist_ok=True)

print(f"[DEBUG] WEB_DIR: {WEB_DIR}")
print(f"[DEBUG] WEB_DIR exists: {WEB_DIR.exists()}")
print(f"[DEBUG] DATA_DIR: {DATA_DIR}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期管理"""
    print("🚀 正在启动服务...")
    print(f"📁 Web目录: {WEB_DIR}")
    print(f"📁 数据目录: {DATA_DIR}")

    # 检查 web 目录
    if not WEB_DIR.exists():
        print(f"⚠️  警告: Web目录不存在!")
    else:
        templates_dir = WEB_DIR / "templates"
        static_dir = WEB_DIR / "static"
        print(f"   templates 存在: {templates_dir.exists()}")
        print(f"   static 存在: {static_dir.exists()}")

    llm_status = get_cached_llm_runtime_status(force_refresh=True)
    if llm_status["available"]:
        print(f"[LLM] ready provider={llm_status['provider']} model={llm_status['model']}")
    elif llm_status["error"]:
        print(f"[LLM] initialization failed: {llm_status['error']}")
    else:
        print("[LLM] configured provider is unavailable")

    print("✅ 服务启动完成")
    print("=" * 50)
    print("🌐 请访问: http://localhost:8000")
    print("📖 API文档: http://localhost:8000/docs")
    print("=" * 50)

    yield

    print("👋 服务关闭")


def create_app() -> FastAPI:
    """创建 FastAPI 应用"""

    app = FastAPI(
        title="🎣 防钓鱼邮件检测系统",
        description="基于规则引擎和大语言模型的钓鱼邮件检测服务",
        version="5.0.0",
        lifespan=lifespan
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # 挂载静态文件
    static_dir = WEB_DIR / "static"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
        print(f"✅ 已挂载静态文件: {static_dir}")
    else:
        print(f"⚠️  静态文件目录不存在: {static_dir}")

    # 注册 API 路由
    app.include_router(router, prefix="/api/v1", tags=["邮件检测"])
    app.include_router(llm_settings_router, prefix="/api/v1", tags=["LLM Settings"])

    # 主页
    @app.get("/", response_class=HTMLResponse, tags=["页面"])
    async def home():
        template_path = WEB_DIR / "templates" / "index.html"
        print(f"[DEBUG] 尝试读取模板: {template_path}")
        print(f"[DEBUG] 模板存在: {template_path.exists()}")

        if template_path.exists():
            try:
                content = template_path.read_text(encoding="utf-8")
                return content
            except Exception as e:
                return f"<html><body><h1>读取模板失败</h1><p>{e}</p></body></html>"

        # 前端文件未找到时的详细提示
        return f"""
        <html>
            <head>
                <title>防钓鱼邮件检测系统</title>
                <style>
                    body {{ font-family: sans-serif; padding: 50px; background: #1a1a2e; color: #fff; }}
                    .error {{ background: rgba(255,0,0,0.2); padding: 20px; border-radius: 10px; margin: 20px 0; }}
                    code {{ background: #333; padding: 2px 8px; border-radius: 4px; }}
                    a {{ color: #4facfe; }}
                </style>
            </head>
            <body>
                <h1>🎣 防钓鱼邮件检测系统 V5</h1>
                <div class="error">
                    <h2>⚠️ 前端文件未找到</h2>
                    <p>期望路径: <code>{template_path}</code></p>
                    <p>WEB_DIR: <code>{WEB_DIR}</code></p>
                    <p>WEB_DIR 存在: <code>{WEB_DIR.exists()}</code></p>
                </div>
                <h3>解决方法:</h3>
                <ol>
                    <li>确保 <code>web</code> 文件夹与程序在同一目录</li>
                    <li>或者确保打包时包含了 web 文件夹</li>
                </ol>
                <p><a href="/docs">访问 API 文档</a>（API 功能可正常使用）</p>
            </body>
        </html>
        """

    return app


app = create_app()

#!/usr/bin/env python3
"""
app_launcher.py - 应用启动器
注意：不使用系统环境变量，只从 .env 文件读取配置
"""
import os
import sys
import webbrowser
import threading
import time


def get_base_path():
    """获取基础路径"""
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


# 设置工作目录
BASE_DIR = get_base_path()
os.chdir(BASE_DIR)

# 添加到 Python 路径
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)


# 注意：不再使用 load_dotenv()，由各模块自己读取 .env 文件
# 这样可以避免污染系统环境变量


def open_browser():
    """延迟打开浏览器"""
    time.sleep(1.5)
    webbrowser.open('http://localhost:8000')


def main():
    print("=" * 50)
    print("🎣 防钓鱼邮件检测系统 ")
    print("=" * 50)
    print(f"程序目录: {BASE_DIR}")

    # 检查 .env 文件
    env_path = os.path.join(BASE_DIR, '.env')
    if os.path.exists(env_path):
        print(f"✅ 找到配置文件: {env_path}")
    else:
        print(f"⚠️  未找到配置文件: {env_path}")
        print(f"   如需启用 AI 分析，请创建 .env 文件并配置 LLM_PROVIDER 以及对应的 API Key")

    print("=" * 50)
    print("正在启动服务...")

    # 自动打开浏览器
    threading.Thread(target=open_browser, daemon=True).start()

    # 启动服务
    import uvicorn
    from src.api.app import app

    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8000,
        log_level="info"
    )


if __name__ == "__main__":
    main()

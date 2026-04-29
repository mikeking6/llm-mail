#!/usr/bin/env python3
"""
build.py - 打包脚本
"""
import os
import sys
import shutil
import subprocess
from pathlib import Path


def clean_build():
    """清理之前的构建文件"""
    dirs_to_clean = ['build', 'dist', '__pycache__']
    for d in dirs_to_clean:
        if os.path.exists(d):
            print(f"清理 {d}...")
            shutil.rmtree(d)

    # 清理 .pyc 文件
    for root, dirs, files in os.walk('.'):
        for f in files:
            if f.endswith('.pyc'):
                os.remove(os.path.join(root, f))
        for d in dirs:
            if d == '__pycache__':
                shutil.rmtree(os.path.join(root, d))


def build():
    """执行打包"""
    print("=" * 50)
    print("🔨 开始打包 防钓鱼邮件检测系统")
    print("=" * 50)

    # 清理
    print("\n📁 清理旧文件...")
    clean_build()

    # 检查依赖
    print("\n📦 检查 PyInstaller...")
    try:
        import PyInstaller
        print(f"   PyInstaller 版本: {PyInstaller.__version__}")
    except ImportError:
        print("   未安装 PyInstaller，正在安装...")
        subprocess.run([sys.executable, '-m', 'pip', 'install', 'pyinstaller'])

    # 打包
    print("\n🚀 开始打包...")
    result = subprocess.run([
        sys.executable, '-m', 'PyInstaller',
        'phishing_detector.spec',
        '--clean',
        '--noconfirm'
    ])

    if result.returncode == 0:
        print("\n" + "=" * 50)
        print("✅ 打包成功！")
        print("=" * 50)
        print(f"\n📁 输出目录: dist/PhishingDetector/")
        print("📄 可执行文件: dist/PhishingDetector/PhishingDetector.exe")
        print("\n运行方式:")
        print("   1. 进入 dist/PhishingDetector/ 目录")
        print("   2. 双击 PhishingDetector.exe")
        print("   3. 浏览器会自动打开 http://localhost:8000")

        # 创建数据目录
        data_dir = Path("dist/PhishingDetector/data")
        data_dir.mkdir(exist_ok=True)
        print(f"\n📁 已创建数据目录: {data_dir}")

        # 复制 .env.example
        env_example = Path(".env.example")
        if env_example.exists():
            shutil.copy(env_example, "dist/PhishingDetector/.env.example")
            print("📄 已复制 .env.example")

    else:
        print("\n❌ 打包失败！")
        sys.exit(1)


if __name__ == "__main__":
    build()
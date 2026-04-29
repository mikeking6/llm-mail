# -*- mode: python ; coding: utf-8 -*-

import os

block_cipher = None

ROOT_DIR = os.path.dirname(os.path.abspath(SPEC))

# 数据文件：确保 web 资源被正确打包。
datas = [
    # （源路径，打包后目标路径）
    (os.path.join(ROOT_DIR, "web", "templates"), os.path.join("web", "templates")),
    (os.path.join(ROOT_DIR, "web", "static"), os.path.join("web", "static")),
]

# 仅当 config 目录存在且包含文件时才打包。
config_dir = os.path.join(ROOT_DIR, "config")
if os.path.isdir(config_dir):
    has_config_files = any(
        os.path.isfile(os.path.join(dirpath, filename))
        for dirpath, _dirnames, filenames in os.walk(config_dir)
        for filename in filenames
    )
    if has_config_files:
        datas.append((config_dir, "config"))

# 如果存在 .env 文件则一并打包。
env_file = os.path.join(ROOT_DIR, ".env")
if os.path.exists(env_file):
    datas.append((env_file, "."))

hiddenimports = [
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "uvicorn.lifespan.off",
    "fastapi",
    "starlette",
    "starlette.responses",
    "starlette.routing",
    "starlette.middleware",
    "starlette.middleware.cors",
    "pydantic",
    "pydantic_core",
    "httpx",
    "httpcore",
    "openai",
    "yaml",
    "dotenv",
    "imapclient",
    "email",
    "multipart",
    "python_multipart",
]

a = Analysis(
    ["app_launcher.py"],
    pathex=[ROOT_DIR],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="PhishingDetector",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="PhishingDetector",
)

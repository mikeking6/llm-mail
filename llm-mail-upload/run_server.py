#!/usr/bin/env python3
"""
run_server.py - Start the API service.

Usage:
    python run_server.py
    python run_server.py --port 8080
    python run_server.py --reload
"""
import argparse

import uvicorn


def main():
    parser = argparse.ArgumentParser(description="Start the phishing detection API service")
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind address; defaults to localhost for safer local demos",
    )
    parser.add_argument("--port", type=int, default=8000, help="Listen port")
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload in development")

    args = parser.parse_args()

    print("=" * 50)
    print("Phishing Detection API Service")
    print("=" * 50)
    print(f"Address: http://{args.host}:{args.port}")
    print(f"Docs: http://localhost:{args.port}/docs")
    print("=" * 50)

    uvicorn.run(
        "src.api.app:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )


if __name__ == "__main__":
    main()

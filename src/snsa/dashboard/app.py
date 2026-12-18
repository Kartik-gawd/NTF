"""SNSA Dashboard launcher.

Usage:
    python -m snsa.dashboard.app --db snsa.db --port 8080
"""

from snsa.dashboard.server import run_server
import argparse

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SNSA Dashboard")
    parser.add_argument("--db", default="snsa.db", help="Path to SQLite database")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    run_server(args.db, args.host, args.port)

#!/usr/bin/env python3
"""Entry point for Lavalink Conformity.

Usage:
    python run.py [--config config/config.yaml] [--host 127.0.0.1] [--port 8083] [--debug]

With no config present it falls back to the bundled demo network
(generate it first with `python tools/make_demo_data.py`).
"""
import argparse

from conformity.server import create_app


def main() -> None:
    ap = argparse.ArgumentParser(description="Lavalink Conformity server")
    ap.add_argument("--config", default=None, help="path to config YAML")
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()

    app = create_app(args.config)
    server = app.config["CONFORMITY"]["server"]
    host = args.host or server["host"]
    port = args.port or server["port"]
    print(f"  Lavalink Conformity — http://{host}:{port}")
    app.run(host=host, port=port, debug=args.debug)


if __name__ == "__main__":
    main()

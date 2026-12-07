"""CLI entrypoint for running the dockge-mcp server."""

from __future__ import annotations

import logging
import sys

import uvicorn

from dockge_mcp.config import Settings
from dockge_mcp.server import create_app


def main() -> None:
    try:
        settings = Settings()
        settings.validate_startup()
    except Exception as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        sys.exit(1)

    logging.basicConfig(
        level=getattr(logging, settings.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    app = create_app(settings)
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()

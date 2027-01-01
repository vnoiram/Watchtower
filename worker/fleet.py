from __future__ import annotations

import logging
import time
from collections.abc import Callable
from datetime import datetime, timezone

from api.app.config import Settings, get_settings
from api.app.database import SessionLocal
from api.app.services.fleet import run_tick

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("watchtower.fleet")


def run_once(settings: Settings) -> None:
    with SessionLocal() as db:
        run_tick(db, datetime.now(timezone.utc), settings)


def run_forever(
    settings: Settings,
    *,
    run_once_func: Callable[[Settings], None] = run_once,
    sleep_func: Callable[[int], None] = time.sleep,
) -> None:
    while True:
        try:
            run_once_func(settings)
        except Exception:
            logger.exception("fleet tick failed")
        sleep_func(settings.fleet_tick_seconds)


def main() -> None:
    run_forever(get_settings())


if __name__ == "__main__":
    main()

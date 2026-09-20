from __future__ import annotations

import json
import logging
import sys
import time
from contextlib import contextmanager
from typing import Iterator


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "message": record.getMessage(),
        }
        for key in ("request_id", "provider", "operation", "duration", "status", "error"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        return json.dumps(payload, default=str)


def configure_logging() -> logging.Logger:
    logger = logging.getLogger("osint_platform")
    if logger.handlers:
        return logger
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


logger = configure_logging()


@contextmanager
def log_operation(provider: str, operation: str) -> Iterator[None]:
    started = time.perf_counter()
    try:
        yield
        logger.info(
            "operation completed",
            extra={
                "provider": provider,
                "operation": operation,
                "duration": round(time.perf_counter() - started, 3),
                "status": "success",
            },
        )
    except Exception as exc:
        logger.warning(
            "operation failed",
            extra={
                "provider": provider,
                "operation": operation,
                "duration": round(time.perf_counter() - started, 3),
                "status": "failed",
                "error": str(exc),
            },
        )
        raise


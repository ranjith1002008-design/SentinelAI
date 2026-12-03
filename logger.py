"""File logging for SentinelAI (logs/sentinel.log) with secret redaction."""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from utils.security import redact, restrict_permissions

LOGGER_NAME = "sentinel"
LOG_FILENAME = "sentinel.log"
LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
MAX_LOG_BYTES = 1_000_000
LOG_BACKUPS = 3


class RedactingFormatter(logging.Formatter):
    """Mask secrets in the whole formatted record, tracebacks included."""

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def get_logger(log_dir: Path | str, level: str = "INFO") -> logging.Logger:
    """Return the root SentinelAI logger, attached to ``<log_dir>/sentinel.log``.

    The call is idempotent for the same directory; a different directory
    replaces the previous file handler.
    """
    log_path = (Path(log_dir) / LOG_FILENAME).resolve()
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(getattr(logging, str(level).upper(), logging.INFO))
    logger.propagate = False

    for handler in list(logger.handlers):
        if isinstance(handler, logging.FileHandler) and Path(handler.baseFilename) == log_path:
            return logger
        logger.removeHandler(handler)
        handler.close()

    log_path.parent.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(log_path, maxBytes=MAX_LOG_BYTES, backupCount=LOG_BACKUPS, encoding="utf-8")
    handler.setFormatter(RedactingFormatter(LOG_FORMAT))
    logger.addHandler(handler)
    restrict_permissions(log_path.parent, 0o700)
    restrict_permissions(log_path, 0o600)
    return logger

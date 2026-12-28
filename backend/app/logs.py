"""One JSON object per line on stdout. Requests are logged by path only: no bodies, queries or cookies."""
import json
import logging
import sys
from datetime import datetime, timezone

FIELDS = ("request_id", "method", "path", "status", "ms", "user_id", "run_id", "event")


class JsonLines(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        line = {"time": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
                "level": record.levelname.lower(), "message": record.getMessage()}
        line |= {f: getattr(record, f) for f in FIELDS if getattr(record, f, None) is not None}
        if record.exc_info:
            line["error"] = record.exc_info[0].__name__
            frame = record.exc_info[2]
            while frame and frame.tb_next:
                frame = frame.tb_next
            if frame:  # where, not what: messages can hold personal data
                line["at"] = f"{frame.tb_frame.f_code.co_filename.replace("\\", "/").rsplit('/', 1)[-1]}:{frame.tb_lineno}"
        return json.dumps(line, ensure_ascii=False)


def set_up(level: int = logging.INFO) -> None:
    if hasattr(sys.stdout, "reconfigure"):  # a Windows console may not be UTF-8
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLines())
    logger = logging.getLogger("kaapan")
    logger.handlers, logger.propagate = [handler], False
    logger.setLevel(level)

"""Scan proxy / OSS access logs for SilverFox delivery-chain requests."""

from __future__ import annotations

import json
import re
from typing import Iterable, List, Optional

from .indicators import classify_request

#: nginx / Apache combined log format.
_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)


def parse_line(line: str) -> Optional[dict]:
    """Parse one combined-format access log line, or return ``None``."""
    m = _COMBINED.match(line.strip())
    if not m:
        return None
    return {
        "ip": m.group("ip"),
        "time": m.group("time"),
        "method": m.group("method"),
        "path": m.group("path"),
        "status": int(m.group("status")),
        "user_agent": m.group("ua"),
    }


def parse_json_line(line: str) -> Optional[dict]:
    """Parse a JSONL record with ``path`` and optional ``user_agent`` fields."""
    line = line.strip()
    if not line or not line.startswith("{"):
        return None
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(rec, dict) or "path" not in rec:
        return None
    return {
        "ip": str(rec.get("ip", rec.get("client", ""))),
        "time": str(rec.get("time", "")),
        "method": str(rec.get("method", "GET")),
        "path": str(rec.get("path", "")),
        "status": int(rec.get("status", 0) or 0),
        "user_agent": str(rec.get("user_agent", rec.get("ua", ""))),
    }


def scan_lines(lines: Iterable[str]) -> List[dict]:
    """Return one hit dict per line that matches an OSS delivery indicator."""
    hits: List[dict] = []
    for lineno, raw in enumerate(lines, 1):
        rec = parse_line(raw) or parse_json_line(raw)
        if rec is None:
            continue
        verdict = classify_request(rec["path"], rec["user_agent"])
        if verdict["level"] == "none":
            continue
        hit = dict(rec)
        hit.update(verdict)
        hit["line"] = lineno
        hits.append(hit)
    return hits


def scan_text(text: str) -> List[dict]:
    return scan_lines(text.splitlines())


def summarise(hits: List[dict]) -> dict:
    """Aggregate hits by level, client IP and path."""
    by_level: dict = {}
    by_ip: dict = {}
    by_path: dict = {}
    for hit in hits:
        level = hit.get("level", "none")
        ip = hit.get("ip", "")
        path = hit.get("path", "")
        by_level[level] = by_level.get(level, 0) + 1
        by_ip[ip] = by_ip.get(ip, 0) + 1
        by_path[path] = by_path.get(path, 0) + 1
    return {"total": len(hits), "by_level": by_level, "by_ip": by_ip, "by_path": by_path}

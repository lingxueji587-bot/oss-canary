"""A small HTTP canary that answers SilverFox-style OSS requests and logs them.

Deploy it where a loader would look for its object store (or point a test host at
it), then watch ``hits`` / the JSONL log: any client asking for ``/gp.dat``,
``/f.dat``, ``/tad`` and friends is a host worth investigating.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterable, List, Optional, Sequence

from .indicators import SUFFIXES, classify_request

CANARY_BODY = b"oss-canary: this host is not a SilverFox distribution point.\n"
DEFAULT_LOG = "canary_hits.jsonl"


class _ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class CanaryServer:
    """HTTP server that records requests to the SilverFox object suffixes.

    Every configured suffix answers ``200`` with a small non-malicious body and
    the request is appended to :attr:`hits`. Any other path answers ``404`` and
    is still logged so enumeration attempts are visible.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        suffixes: Optional[Sequence[str]] = None,
        log_path: Optional[str] = None,
        status: int = 200,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.suffixes = tuple(s.lower() for s in (suffixes or SUFFIXES))
        self.log_path = log_path
        self.status = int(status)
        self.hits: List[dict] = []
        self._lock = threading.Lock()
        self._httpd: Optional[_ReusableHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> "CanaryServer":
        canary = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "oss-canary/0.1"

            def _respond(self, method: str) -> None:
                path = self.path.split("?", 1)[0]
                matched = path.lower() in canary.suffixes
                status = canary.status if matched else 404
                body = CANARY_BODY if matched else b"not found\n"
                canary._record(
                    {
                        "ts": time.time(),
                        "client": self.client_address[0] if self.client_address else "",
                        "method": method,
                        "path": self.path,
                        "user_agent": self.headers.get("User-Agent", ""),
                        "status": status,
                    }
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                self._respond("GET")

            def do_HEAD(self) -> None:  # noqa: N802
                self._respond("HEAD")

            def do_POST(self) -> None:  # noqa: N802
                self._respond("POST")

            def log_message(self, fmt: str, *args) -> None:  # noqa: A003
                return

        self._httpd = _ReusableHTTPServer((self.host, self.port), Handler)
        if self.port == 0:
            self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        httpd = self._httpd
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
            self._httpd = None
        thread = self._thread
        if thread is not None:
            thread.join(timeout=5)
            self._thread = None

    def wait(self) -> None:  # pragma: no cover - blocking helper
        thread = self._thread
        if thread is not None:
            thread.join()

    def __enter__(self) -> "CanaryServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    # -- hits --------------------------------------------------------------

    def _record(self, hit: dict) -> None:
        with self._lock:
            self.hits.append(hit)
            if self.log_path:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(hit, ensure_ascii=False) + "\n")

    @property
    def url(self) -> str:
        host = "127.0.0.1" if self.host in ("0.0.0.0", "::") else self.host
        return f"http://{host}:{self.port}"

    # -- log helpers -------------------------------------------------------

    def load_log(self, path: str) -> List[dict]:
        """Read a JSONL log back into a list of hits."""
        out: List[dict] = []
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        out.append(json.loads(line))
        except FileNotFoundError:
            pass
        return out

    @staticmethod
    def score_hits(hits: Iterable[dict]) -> dict:
        """Summarise hits: totals per path, per client and per classifier level."""
        total = 0
        by_path: dict = {}
        by_client: dict = {}
        by_level: dict = {}
        for hit in hits:
            total += 1
            path = hit.get("path", "")
            client = hit.get("client", "")
            by_path[path] = by_path.get(path, 0) + 1
            by_client[client] = by_client.get(client, 0) + 1
            level = classify_request(path, hit.get("user_agent", ""))["level"]
            by_level[level] = by_level.get(level, 0) + 1
        return {"total": total, "by_path": by_path, "by_client": by_client, "by_level": by_level}

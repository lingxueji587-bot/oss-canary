"""Command line interface for oss-canary."""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import List, Optional

from .canary import CanaryServer, DEFAULT_LOG
from .indicators import SUFFIXES, classify_request
from .scan import scan_lines, summarise

LEVELS = ("none", "medium", "high")


def cmd_serve(args: argparse.Namespace) -> int:
    server = CanaryServer(host=args.host, port=args.port, log_path=args.log)
    server.start()
    print(f"oss-canary listening on {server.url} (log: {args.log})")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("stopping")
    finally:
        server.stop()
    print(f"hits: {len(server.hits)}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    min_index = LEVELS.index(args.min_level)
    total = 0
    findings: List[dict] = []
    for path in args.files:
        if path == "-":
            lines = sys.stdin.read().splitlines()
        else:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        for hit in scan_lines(lines):
            total += 1
            if LEVELS.index(hit["level"]) >= min_index:
                findings.append(hit)
    summary = summarise(findings)
    if args.json:
        print(json.dumps({"summary": summary, "hits": findings}, ensure_ascii=False, indent=2))
    else:
        print(f"scanned hits: {total}, reported: {len(findings)}")
        print(f"levels: {summary['by_level']}")
        for hit in findings[: args.limit]:
            print(
                f"  {hit['level']:6} {hit['ip']} {hit['method']} {hit['path']}"
                f" ua={hit['user_agent']!r}"
            )
    return 1 if findings else 0


def cmd_suffixes(_args: argparse.Namespace) -> int:
    for suffix in SUFFIXES:
        print(suffix)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    verdict = classify_request(args.path, args.ua)
    print(json.dumps(verdict, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="oss-canary", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="run the HTTP canary")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8080)
    p_serve.add_argument("--log", default=DEFAULT_LOG)
    p_serve.set_defaults(func=cmd_serve)

    p_scan = sub.add_parser("scan", help="scan access logs for SilverFox object fetches")
    p_scan.add_argument("files", nargs="+")
    p_scan.add_argument("--json", action="store_true")
    p_scan.add_argument("--min-level", choices=LEVELS, default="medium")
    p_scan.add_argument("--limit", type=int, default=50)
    p_scan.set_defaults(func=cmd_scan)

    p_suffix = sub.add_parser("suffixes", help="print the observed object suffixes")
    p_suffix.set_defaults(func=cmd_suffixes)

    p_check = sub.add_parser("check", help="classify one request")
    p_check.add_argument("path")
    p_check.add_argument("--ua", default="")
    p_check.set_defaults(func=cmd_check)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

"""CLI for net-dns-wire."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import build_query, parse_message


def build_parser():
    p = argparse.ArgumentParser(
        prog="net-dns-wire", description="Build DNS queries and inspect wire packets."
    )
    sub = p.add_subparsers(dest="command", required=True)
    query = sub.add_parser("query", help="build a query packet as hex")
    query.add_argument("name")
    query.add_argument("--type", default="A")
    query.add_argument("--id", type=int, default=0x1234)
    query.add_argument("--json", action="store_true")
    parse = sub.add_parser("parse", help="parse a packet hex string or stdin")
    parse.add_argument("hex", nargs="?", default=None)
    parse.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "query":
            packet = build_query(args.name, args.type, query_id=args.id)
            result = {"hex": packet.hex(), "bytes": len(packet)}
            print(json.dumps(result) if args.json else result["hex"])
            return 0
        hex_text = args.hex or sys.stdin.read().strip()
        message = parse_message(bytes.fromhex(hex_text.strip()))
        print(json.dumps(message, indent=2) if args.json else message)
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

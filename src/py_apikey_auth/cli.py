"""CLI for py-apikey-auth."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from . import __version__
from .app import create_app
from .store import ApiKeyStore


def build_parser():
    p = argparse.ArgumentParser(
        prog="py-apikey-auth",
        description="Create, list, revoke, and rotate scoped API keys.",
    )
    sub = p.add_subparsers(dest="command", required=True)
    c = sub.add_parser("create", help="create a key and print it once")
    c.add_argument("--name", required=True)
    c.add_argument("--tenant", default="default")
    c.add_argument("--scopes", default="read", help="comma-separated scopes")
    c.add_argument("--db", type=Path, default=Path("api_keys.db"))
    lst = sub.add_parser("list", help="list key metadata")
    lst.add_argument("--tenant")
    lst.add_argument("--db", type=Path, default=Path("api_keys.db"))
    rv = sub.add_parser("revoke", help="revoke a key by id")
    rv.add_argument("key_id", type=int)
    rv.add_argument("--db", type=Path, default=Path("api_keys.db"))
    ro = sub.add_parser("rotate", help="rotate a key")
    ro.add_argument("key_id", type=int)
    ro.add_argument("--grace-seconds", type=float, default=0)
    ro.add_argument("--db", type=Path, default=Path("api_keys.db"))
    serve = sub.add_parser("serve", help="run the demo API")
    serve.add_argument("--db", type=Path, default=Path("api_keys.db"))
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        store = ApiKeyStore(args.db)
        if args.command == "create":
            scopes = tuple(s.strip() for s in args.scopes.split(",") if s.strip())
            created = store.create(args.name, scopes, args.tenant)
            print(
                json.dumps(
                    {
                        "id": created.record.id,
                        "key": created.secret_key,
                        "record": created.record.to_dict(),
                    },
                    indent=2,
                )
            )
            return 0
        if args.command == "list":
            print(json.dumps([r.to_dict() for r in store.list(args.tenant)], indent=2))
            return 0
        if args.command == "revoke":
            print("revoked" if store.revoke(args.key_id) else "not found or already revoked")
            return 0 if store.get(args.key_id) else 1
        if args.command == "rotate":
            created = store.rotate(args.key_id, args.grace_seconds)
            print(json.dumps({"id": created.record.id, "key": created.secret_key}, indent=2))
            return 0
        uvicorn.run(create_app(store), host=args.host, port=args.port)
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

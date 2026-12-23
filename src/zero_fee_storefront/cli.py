"""CLI entrypoint for zero-fee-storefront-kit."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .mcp_server import serve_stdio
from .security import ConfigError, generate_license_key, scan_for_leaked_secrets, validate_catalog


def check_required_env() -> int:
    missing = [k for k in ("STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "RESEND_API_KEY") if not os.environ.get(k)]
    if missing:
        for k in missing:
            print(f"missing:{k}")
        return 2
    print("env:ok")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="zero-fee-storefront", description="$0/mo Self-Hosted Digital Storefront Kit CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_val = sub.add_parser("validate-catalog")
    p_val.add_argument("catalog_json")
    p_lic = sub.add_parser("generate-license")
    p_lic.add_argument("--count", type=int, default=1)
    p_sc = sub.add_parser("scan-leaks")
    p_sc.add_argument("path")
    sub.add_parser("check-env")
    sub.add_parser("mcp")
    a = ap.parse_args(argv)

    if a.cmd == "mcp":
        return serve_stdio()
    if a.cmd == "check-env":
        return check_required_env()
    if a.cmd == "validate-catalog":
        try:
            items = json.loads(Path(a.catalog_json).read_text(encoding="utf-8"))
            validated = validate_catalog(items)
            print(json.dumps({"ok": True, "products": len(validated)}, indent=2))
            return 0
        except (ConfigError, ValueError, OSError) as exc:
            print(f"ConfigError: {exc}", file=sys.stderr)
            return 2
    if a.cmd == "generate-license":
        for _ in range(max(1, a.count)):
            print(generate_license_key())
        return 0
    if a.cmd == "scan-leaks":
        leaks = scan_for_leaked_secrets(Path(a.path))
        print(json.dumps({"ok": len(leaks) == 0, "leaks": leaks}, indent=2))
        return 0 if not leaks else 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

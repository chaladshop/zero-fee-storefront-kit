"""Zero-dependency stdio JSON-RPC MCP server for zero-fee-storefront-kit."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .security import (
    ConfigError,
    generate_license_key,
    scan_for_leaked_secrets,
    validate_catalog,
    verify_stripe_signature,
)

TOOLS = [
    {
        "name": "storefront_validate_catalog",
        "description": "Validate a digital product catalog JSON array (slugs, positive integer price_cents, ISO currency, HTTPS URLs).",
        "inputSchema": {
            "type": "object",
            "properties": {"items": {"type": "array", "items": {"type": "object"}}},
            "required": ["items"],
        },
    },
    {
        "name": "storefront_verify_stripe_webhook",
        "description": "Verify a Stripe-Signature HMAC-SHA256 header against a raw webhook payload and 300s replay window.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload": {"type": "string"},
                "sig_header": {"type": "string"},
                "secret": {"type": "string"},
                "now_ts": {"type": "integer"},
            },
            "required": ["payload", "sig_header", "secret"],
        },
    },
    {
        "name": "storefront_generate_license",
        "description": "Generate cryptographically secure CS-XXXX-XXXX-XXXX-XXXX license keys.",
        "inputSchema": {
            "type": "object",
            "properties": {"count": {"type": "integer", "minimum": 1, "maximum": 50}},
        },
    },
    {
        "name": "storefront_scan_leaks",
        "description": "Scan a local storefront directory or file for accidentally embedded Stripe/Resend live secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
]


def handle_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "storefront_validate_catalog":
            validated = validate_catalog(args.get("items", []))
            return {"ok": True, "count": len(validated)}
        if name == "storefront_verify_stripe_webhook":
            valid = verify_stripe_signature(
                str(args.get("payload", "")).encode("utf-8"),
                str(args.get("sig_header", "")),
                str(args.get("secret", "")),
                now_ts=args.get("now_ts"),
            )
            return {"ok": True, "valid": valid}
        if name == "storefront_generate_license":
            cnt = max(1, min(50, int(args.get("count", 1))))
            return {"ok": True, "keys": [generate_license_key() for _ in range(cnt)]}
        if name == "storefront_scan_leaks":
            findings = scan_for_leaked_secrets(Path(str(args.get("path", "."))))
            return {"ok": len(findings) == 0, "leaks_count": len(findings), "findings": findings}
        return {"ok": False, "error": f"Unknown tool: {name}"}
    except ConfigError as exc:
        return {"ok": False, "error": str(exc)}


def serve_stdio() -> int:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        req = json.loads(line)
        rid = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0", "id": rid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "zero-fee-storefront-kit", "version": "1.0.0"},
                },
            }
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            data = handle_tool(str(params.get("name", "")), params.get("arguments") or {})
            resp = {
                "jsonrpc": "2.0", "id": rid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                    "isError": not bool(data.get("ok")),
                },
            }
        else:
            continue
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0

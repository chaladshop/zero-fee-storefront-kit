"""Deterministic security & functional test suite (all 8 assertions from Muse QA spec)."""
from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from zero_fee_storefront.cli import main as cli_main
from zero_fee_storefront.mcp_server import handle_tool
from zero_fee_storefront.security import (
    ConfigError,
    IdempotentOrderStore,
    LICENSE_RE,
    generate_license_key,
    scan_for_leaked_secrets,
    sign_download_token,
    sign_stripe_header,
    validate_catalog,
    validate_email,
    verify_download_token,
    verify_stripe_signature,
)


class StorefrontSecurityTests(unittest.TestCase):
    def test_1_missing_env_exits_2(self) -> None:
        env = {k: v for k, v in os.environ.items() if k not in ("STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "RESEND_API_KEY")}
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        r = subprocess.run([sys.executable, "-m", "zero_fee_storefront.cli", "check-env"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 2)
        self.assertIn("missing:STRIPE_SECRET_KEY", r.stdout)

    def test_2_invalid_catalog_raises_config_error(self) -> None:
        bad = [{"slug": "demo", "price_cents": 0, "currency": "usd ", "success_url": "http://insecure.local", "cancel_url": "https://ok.local"}]
        with self.assertRaises(ConfigError) as ctx:
            validate_catalog(bad)
        msg = str(ctx.exception)
        self.assertIn("price_cents", msg)
        self.assertIn("currency", msg)
        self.assertIn("success_url", msg)

    def test_3_altered_stripe_signature_rejected(self) -> None:
        payload = b'{"id":"evt_1","type":"checkout.session.completed"}'
        sig = sign_stripe_header(payload, "unit_test_secret_abc", timestamp=1700000000)
        tampered = sig[:-4] + "dead"
        self.assertFalse(verify_stripe_signature(payload, tampered, "unit_test_secret_abc", now_ts=1700000010))
        self.assertTrue(verify_stripe_signature(payload, sig, "unit_test_secret_abc", now_ts=1700000010))

    def test_4_stale_webhook_timestamp_301s_rejected(self) -> None:
        payload = b'{"id":"evt_old"}'
        sig = sign_stripe_header(payload, "unit_test_secret_abc", timestamp=1700000000)
        self.assertFalse(verify_stripe_signature(payload, sig, "unit_test_secret_abc", now_ts=1700000301))

    def test_5_idempotent_order_fulfillment_creates_one_order(self) -> None:
        store = IdempotentOrderStore(":memory:")
        first = store.fulfill_checkout_event("evt_dup_1", "cs_1", "Buyer@Example.com", "zero-fee-storefront-kit", 4900)
        second = store.fulfill_checkout_event("evt_dup_1", "cs_1", "Buyer@Example.com", "zero-fee-storefront-kit", 4900)
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(first["license_key"], second["license_key"])
        cnt = store.conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0]
        self.assertEqual(cnt, 1)

    def test_6_license_format_and_10000_uniqueness(self) -> None:
        rng = random.Random(20261223)
        keys = [generate_license_key(rng) for _ in range(10000)]
        self.assertEqual(len(set(keys)), 10000)
        for k in keys[:50]:
            self.assertRegex(k, LICENSE_RE)

    def test_7_email_validation_edge_cases(self) -> None:
        for bad in ("a@b", "a@@b.com", "a b@c.com", ("x" * 250) + "@b.com"):
            with self.assertRaises(ConfigError):
                validate_email(bad)
        self.assertEqual(validate_email("Buyer+Tag@Example.co.th"), "buyer+tag@example.co.th")

    def test_8_zero_secret_leaks_and_download_token_expiry(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        leaks = scan_for_leaked_secrets(repo_root / "src")
        self.assertEqual(leaks, [])
        tok = sign_download_token("ord_1", "pro-kit", "buyer@example.com", "dl_sec_123", expires_at=1700000600)
        self.assertTrue(verify_download_token(tok, "ord_1", "pro-kit", "buyer@example.com", "dl_sec_123", now_ts=1700000100))
        self.assertFalse(verify_download_token(tok, "ord_1", "pro-kit", "buyer@example.com", "dl_sec_123", now_ts=1700000601))

    def test_9_mcp_tool_handlers(self) -> None:
        r1 = handle_tool("storefront_generate_license", {"count": 2})
        self.assertTrue(r1["ok"])
        self.assertEqual(len(r1["keys"]), 2)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.txt"
            p.write_text("hello world", encoding="utf-8")
            r2 = handle_tool("storefront_scan_leaks", {"path": str(p)})
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["leaks_count"], 0)


if __name__ == "__main__":
    unittest.main()

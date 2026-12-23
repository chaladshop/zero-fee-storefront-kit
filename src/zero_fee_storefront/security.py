"""Fail-closed security primitives for zero-fee-storefront-kit (Python stdlib only)."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
LICENSE_RE = re.compile(r"^CS-[A-Z2-9]{4}(-[A-Z2-9]{4}){3}$")
EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$")
SECRET_PATTERNS = [
    re.compile(r"sk_(?:live|test)_[A-Za-z0-9]{16,}"),
    re.compile(r"whsec_[A-Za-z0-9]{16,}"),
    re.compile(r"re_[A-Za-z0-9]{20,}"),
]


class ConfigError(ValueError):
    """Raised fail-closed when storefront catalog or environment config is invalid."""


def validate_email(raw: str) -> str:
    cleaned = str(raw or "").strip().lower()
    if not cleaned or len(cleaned) > 254 or " " in cleaned or ".." in cleaned:
        raise ConfigError(f"Invalid email address: {raw!r}")
    if not EMAIL_RE.match(cleaned):
        raise ConfigError(f"Invalid email address: {raw!r}")
    return cleaned


def validate_catalog(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not isinstance(items, list) or not items:
        raise ConfigError("Catalog must be a non-empty list of product objects.")
    errors: list[str] = []
    seen_slugs: set[str] = set()
    for idx, it in enumerate(items):
        slug = str(it.get("slug") or "").strip()
        if not re.match(r"^[a-z0-9][a-z0-9-]{1,63}$", slug):
            errors.append(f"item[{idx}].slug invalid: {slug!r}")
        elif slug in seen_slugs:
            errors.append(f"item[{idx}].slug duplicate: {slug!r}")
        seen_slugs.add(slug)

        price = it.get("price_cents")
        if not isinstance(price, int) or price <= 0:
            errors.append(f"item[{idx}].price_cents must be positive int, got {price!r}")

        cur = it.get("currency")
        if not isinstance(cur, str) or cur != cur.strip() or not re.match(r"^[a-z]{3}$", cur):
            errors.append(f"item[{idx}].currency must be trimmed 3-letter lowercase ISO code, got {cur!r}")

        for url_field in ("success_url", "cancel_url"):
            u = str(it.get(url_field) or "")
            if not u.startswith("https://"):
                errors.append(f"item[{idx}].{url_field} must start with https://, got {u!r}")

    if errors:
        raise ConfigError("; ".join(errors))
    return items


def sign_stripe_header(payload: bytes, secret: str, timestamp: int | None = None) -> str:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    signed = f"{ts}.".encode("utf-8") + payload
    sig = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def verify_stripe_signature(
    payload: bytes,
    sig_header: str,
    secret: str,
    now_ts: int | None = None,
    tolerance_sec: int = 300,
) -> bool:
    if not sig_header or not secret:
        return False
    parts = {}
    v1_sigs: list[str] = []
    for chunk in sig_header.split(","):
        if "=" not in chunk:
            continue
        k, v = chunk.split("=", 1)
        k, v = k.strip(), v.strip()
        if k == "v1":
            v1_sigs.append(v)
        else:
            parts[k] = v
    if "t" not in parts or not v1_sigs or not parts["t"].isdigit():
        return False
    ts = int(parts["t"])
    now = int(time.time()) if now_ts is None else int(now_ts)
    if abs(now - ts) > tolerance_sec:
        return False
    expected = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, cand) for cand in v1_sigs)


def generate_license_key(rng: Any = None) -> str:
    chooser = rng.choice if rng is not None else secrets.choice
    groups = ["".join(chooser(ALPHABET) for _ in range(4)) for _ in range(4)]
    key = "CS-" + "-".join(groups)
    assert LICENSE_RE.match(key), f"Generated invalid license key: {key}"
    return key


def sign_download_token(order_id: str, product_slug: str, buyer_email: str, secret: str, expires_at: int) -> str:
    email_norm = validate_email(buyer_email)
    msg = f"{order_id}|{product_slug}|{email_norm}|{int(expires_at)}".encode("utf-8")
    mac = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"{int(expires_at)}.{mac}"


def verify_download_token(
    token: str,
    order_id: str,
    product_slug: str,
    buyer_email: str,
    secret: str,
    now_ts: int | None = None,
) -> bool:
    if "." not in token or not secret:
        return False
    exp_s, mac = token.split(".", 1)
    if not exp_s.isdigit():
        return False
    exp = int(exp_s)
    now = int(time.time()) if now_ts is None else int(now_ts)
    if now > exp:
        return False
    expected = sign_download_token(order_id, product_slug, buyer_email, secret, exp).split(".", 1)[1]
    return hmac.compare_digest(expected, mac)


def scan_for_leaked_secrets(root: Path, extra_sentinels: list[str] | None = None) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]
    for f in sorted(files):
        text = f.read_text(encoding="utf-8", errors="ignore")
        for rx in SECRET_PATTERNS:
            for m in rx.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                findings.append({"file": str(f), "line": line, "pattern": rx.pattern})
        for sent in (extra_sentinels or []):
            if sent and sent in text:
                findings.append({"file": str(f), "line": 1, "pattern": "sentinel"})
    return findings


class IdempotentOrderStore:
    """Local SQLite reference mirroring the Cloudflare D1 idempotent fulfillment schema."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS processed_events (
                event_id TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS orders (
                session_id TEXT PRIMARY KEY,
                buyer_email TEXT NOT NULL,
                product_slug TEXT NOT NULL,
                amount_cents INTEGER NOT NULL,
                license_key TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL
            );
            """
        )

    def fulfill_checkout_event(
        self,
        event_id: str,
        session_id: str,
        buyer_email: str,
        product_slug: str,
        amount_cents: int,
    ) -> dict[str, Any]:
        email_norm = validate_email(buyer_email)
        cur = self.conn.cursor()
        existing = cur.execute("SELECT 1 FROM processed_events WHERE event_id = ?", (event_id,)).fetchone()
        if existing:
            row = cur.execute("SELECT license_key FROM orders WHERE session_id = ?", (session_id,)).fetchone()
            return {"duplicate": True, "license_key": row[0] if row else None}
        key = generate_license_key()
        now = int(time.time())
        cur.execute("INSERT INTO processed_events (event_id, created_at) VALUES (?, ?)", (event_id, now))
        cur.execute(
            "INSERT INTO orders (session_id, buyer_email, product_slug, amount_cents, license_key, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (session_id, email_norm, product_slug, int(amount_cents), key, now),
        )
        self.conn.commit()
        return {"duplicate": False, "license_key": key}

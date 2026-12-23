# THREAT_MODEL.md — chaladshop/zero-fee-storefront-kit

- **Scope:** Cloudflare Workers + D1 + Stripe Checkout + Resend delivery of digital ZIPs at $0/mo; protect payment integrity, download entitlement, and customer data.
- **Stripe webhooks:** Verify `Stripe-Signature` HMAC against the raw request body using the endpoint secret; reject missing, invalid, or stale (>5 minutes) signatures before parsing or fulfilling.
- **Replay/idempotency:** Persist processed Stripe event IDs in D1 with a unique constraint; deduplicate by checkout session/payment intent; make order-state transitions and fulfillment idempotent so retries deliver once.
- **Download tokens:** Issue only after verified payment; use HMAC-signed, expiring tokens bound to order, product, and buyer email, with random nonce, short TTL, and download cap; store only token hashes and support revocation.
- **XSS/SQLi:** Use D1 prepared statements with bound parameters exclusively—never interpolate input into SQL; validate and allowlist inputs, escape all rendered output, and set CSP plus secure headers.
- **Secrets:** Zero hardcoded secrets in code or client bundles; keep Stripe, Resend, and signing keys in Workers secrets, use least-privilege restricted keys, ignore local env files, scan commits, and rotate on exposure.
- **Abuse/privacy:** Rate-limit checkout and download endpoints, collect minimal PII, and never log tokens, secrets, or card data; Stripe-hosted Checkout handles cards.
- **Non-goals:** PCI card processing, physical shipping, inventory, multi-tenancy, automated refunds/disputes, DRM preventing redistribution after download, and defense against compromised Cloudflare/Stripe accounts.

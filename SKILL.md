---
name: zero-fee-storefront-kit
description: Use when building or auditing a $0/mo Cloudflare+Stripe storefront.
---

# zero-fee-storefront-kit

Local-first MIT CLI and stdio MCP server for validating, securing, and deploying a $0/mo self-hosted digital goods storefront (Cloudflare Workers + D1 + Stripe Checkout + Resend).

## Commands

```bash
PYTHONPATH=src python3 -m zero_fee_storefront.cli validate-catalog examples/products.json
PYTHONPATH=src python3 -m zero_fee_storefront.cli generate-license --count 5
PYTHONPATH=src python3 -m zero_fee_storefront.cli scan-leaks ./worker
PYTHONPATH=src python3 -m zero_fee_storefront.cli mcp
```

## Security Rules
- Always verify `Stripe-Signature` HMAC-SHA256 over the raw request body with a `<=300s` replay window.
- Never interpolate user input into D1 SQL; use prepared `.bind(...)` parameters exclusively.
- Never commit `sk_live_`, `whsec_`, or Resend keys into static assets or Worker bundles.

# zero-fee-storefront-kit

[![CI](https://github.com/chaladshop/zero-fee-storefront-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/chaladshop/zero-fee-storefront-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org)
[![Official MCP Registry](https://img.shields.io/badge/MCP_Registry-store.chaladshop.www%2Fai--tools-0f172a)](https://registry.modelcontextprotocol.io/v0/servers?search=chaladshop)


## 30-Second Live Demo

[![zero-fee-storefront-kit 30s Demo](https://www.chaladshop.store/demos/media/demo-zero-fee-storefront-kit.gif)](https://www.chaladshop.store/demos/media/demo-zero-fee-storefront-kit.mp4)

- **Watch HD MP4 (1280x720):** https://www.chaladshop.store/demos/media/demo-zero-fee-storefront-kit.mp4
- **Live Endpoint / Catalog:** https://www.chaladshop.store/mcp/storefront
- **Optional Pro Pack ($49, use `LAUNCH20` for 20% off):** https://buy.stripe.com/00w8wO1UN4XKfyW5CgcjS0d
- **US Sales & Technical Concierge (SMS/Call):** `+1 (915) 335-7114` (Text `DEMO` or `LAUNCH20`)

# Sell Digital Products. Keep the Platform Fee.

## `zero-fee-storefront-kit` — a self-hosted storefront on Cloudflare Workers + D1 + Stripe + Resend. $49 one-time. $0/mo hosting. 0% platform fee.

<!-- LIVE-MCP-START -->
## Try Live MCP (Zero Install)

Test the hosted Chaladshop MCP server directly in Claude Code, Cursor, or any Streamable HTTP MCP client — **no local install required** (listed in the [Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=chaladshop) as `store.chaladshop.www/ai-tools`):

```bash
claude mcp add --transport http chaladshop https://www.chaladshop.store/mcp
```

Or add to your Cursor / MCP client config (`https://www.chaladshop.store/mcp`, Streamable HTTP):

```json
{
  "mcpServers": {
    "chaladshop": {
      "type": "http",
      "url": "https://www.chaladshop.store/mcp"
    }
  }
}
```

Hosted tools: `estimate_context_tokens`, `audit_skill_markdown`, `calculate_storefront_fees`, `list_chaladshop_mit_tools`.
<!-- LIVE-MCP-END -->

- **Stripe Checkout, wired end-to-end** — `worker/src/checkout.ts`, `worker/src/webhooks/stripe.ts`
- **Product catalog in D1** — `migrations/0001_init.sql`, `worker/src/products.ts`, `seed/products.json`
- **Secure file delivery** — signed, expiring download links in `worker/src/downloads.ts`
- **Transactional email via Resend** — receipts and delivery in `worker/src/email.ts`, `templates/receipt.html`
- **Deploy in minutes** — `wrangler.toml`, `.env.example`, `README.md`, `scripts/deploy.sh`

### The math on $1,000 in sales

|  | Gumroad | Your Worker |
|---|---|---|
| Platform fee | ~$100+ (10%+) | **$0** |
| Hosting | Included | **$0/mo** |
| Stripe processing | Applies | Applies |

Same Stripe processing either way. The difference: no platform takes a cut of every sale you make.

**Pay $49 once. Own your storefront. Keep your margin.**

## 30-Second Live Demo (0% Platform Fee · 9/9 Security Tests · 4-Tool MCP)

[![zero-fee-storefront-kit 30s demo](https://www.chaladshop.store/demos/media/demo-zero-fee-storefront-kit.gif)](https://www.chaladshop.store/demos/media/demo-zero-fee-storefront-kit.mp4)

*[Watch full 30s HD video with audio →](https://www.chaladshop.store/demos/media/demo-zero-fee-storefront-kit.mp4)*

---

## Quick Start (100% Free MIT Core — Zero Dependencies)

```bash
# 1. Clone & run security + unit test suite (8/8 deterministic tests)
git clone https://github.com/chaladshop/zero-fee-storefront-kit.git
cd zero-fee-storefront-kit
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 2. Validate your product catalog
PYTHONPATH=src python3 -m zero_fee_storefront.cli validate-catalog examples/products.json

# 3. Generate cryptographically random license keys
PYTHONPATH=src python3 -m zero_fee_storefront.cli generate-license --count 3

# 4. Run as a stdio MCP Server (Claude Code / Cursor / Hermes Agent)
PYTHONPATH=src python3 -m zero_fee_storefront.cli mcp
```

### Install as an Agent Skill

```bash
npx skills add chaladshop/zero-fee-storefront-kit --skill zero-fee-storefront-kit
```

## Included Stdio MCP Tools

- `storefront_validate_catalog` — Validates product JSON (prices, HTTPS URLs, currency codes, slugs) fail-closed.
- `storefront_verify_stripe_webhook` — Verifies Stripe `Stripe-Signature` HMAC-SHA256 & 300-second replay tolerance.
- `storefront_generate_license` — Generates CSPRNG license keys matching `^CS-[A-Z2-9]{4}(-[A-Z2-9]{4}){3}$`.
- `storefront_scan_leaks` — Scans generated storefront artifacts for accidentally embedded Stripe/Resend live keys.

## MIT Core vs Pro Pack ($49 One-Time)

| Feature | MIT Core (Free) | Pro Pack ($49 · Code `LAUNCH20` = $39.20) |
|---|---|---|
| Python CLI + 4-tool stdio MCP Server | Included | Included |
| Stripe HMAC-SHA256 & Replay Verifier | Included | Included |
| Starter Cloudflare Worker + D1 Schema | Minimal core | Full Checkout + Webhook + Signed Downloads + Resend |
| Expiring HMAC Download Token Worker | — | Included (`worker/src/downloads.js`) |
| Idempotent D1 Orders & License Table | — | Included (`migrations/0001_init.sql`) |
| Offline Admin Order Dashboard HTML | — | Included (`admin/dashboard.html`) |
| 30-Minute Cloudflare + Stripe Setup Guide | — | Included (`docs/30-MINUTE-SETUP.md`) |

👉 **Get the Pro Pack ($49, 20% off with `LAUNCH20`):** [www.chaladshop.store](https://www.chaladshop.store) · [chaladshop.gumroad.com](https://chaladshop.gumroad.com/)

See [`THREAT_MODEL.md`](THREAT_MODEL.md) for explicit security guarantees and non-goals.

---

If this saves you time or fees, a star helps other developers find it.

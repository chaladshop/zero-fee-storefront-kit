CREATE TABLE IF NOT EXISTS processed_events (
  event_id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
  session_id TEXT PRIMARY KEY,
  buyer_email TEXT NOT NULL,
  product_slug TEXT NOT NULL,
  amount_cents INTEGER NOT NULL,
  license_key TEXT NOT NULL UNIQUE,
  download_token_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS leads (
  email TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  created_at TEXT NOT NULL
);

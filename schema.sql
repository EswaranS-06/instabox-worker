CREATE TABLE IF NOT EXISTS accounts (
  org_id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  sort_order INTEGER DEFAULT 100,
  enabled INTEGER DEFAULT 1,
  api_key_enc TEXT,
  whsec_enc TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS machines (
  machine_id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT,
  purpose TEXT,
  project TEXT,
  notes TEXT,
  first_seen TEXT,
  last_started TEXT,
  last_seen TEXT,
  updated_by TEXT,
  updated_at TEXT
);

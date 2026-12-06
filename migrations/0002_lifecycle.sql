ALTER TABLE machines ADD COLUMN state TEXT;
ALTER TABLE machines ADD COLUMN deleted_at TEXT;

CREATE INDEX IF NOT EXISTS idx_machines_org_deleted ON machines(org_id, deleted_at);

CREATE TABLE IF NOT EXISTS actions_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT,
  user_id TEXT,
  action TEXT,
  org_id TEXT,
  machine_id TEXT,
  target TEXT,
  ok INTEGER,
  detail TEXT
);

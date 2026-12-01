CREATE TABLE IF NOT EXISTS call_logs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  ticket_id TEXT NOT NULL,
  customer_name TEXT NOT NULL,
  phone_number TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('CONNECTED','NO_ANSWER','BUSY','CALLBACK_REQUESTED','VOICEMAIL')),
  notes TEXT NOT NULL DEFAULT '',
  created_by TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);
CREATE INDEX IF NOT EXISTS idx_call_logs_org_created ON call_logs(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_call_logs_ticket ON call_logs(organization_id, ticket_id, created_at DESC);

CREATE TABLE IF NOT EXISTS site_content (
  section TEXT PRIMARY KEY,
  data_json TEXT NOT NULL CHECK (json_valid(data_json)),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

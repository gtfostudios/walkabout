-- Walkabout Bunyip DNS Module v0.2.0 - SQLite STRICT Schema

CREATE TABLE IF NOT EXISTS bunyip_nodes (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'standalone',
    base_url TEXT NOT NULL,
    api_token_enc TEXT NOT NULL DEFAULT '',
    verify_tls INTEGER NOT NULL DEFAULT 1,
    is_enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 10,
    last_seen_at TEXT,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_bunyip_nodes_base_url ON bunyip_nodes (base_url);
CREATE INDEX IF NOT EXISTS idx_bunyip_nodes_enabled_sort ON bunyip_nodes (is_enabled, sort_order, id);

CREATE TABLE IF NOT EXISTS bunyip_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
) STRICT;

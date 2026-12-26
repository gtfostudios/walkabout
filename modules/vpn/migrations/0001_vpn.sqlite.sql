-- Walkabout VPN Module v0.1.0 (SQLite STRICT)

CREATE TABLE IF NOT EXISTS vpn_peers (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    assigned_ip TEXT NOT NULL,
    tunnel_mode TEXT NOT NULL DEFAULT 'split',
    is_revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_peers_public_key ON vpn_peers (public_key);
CREATE INDEX IF NOT EXISTS idx_vpn_peers_user_id ON vpn_peers (user_id);

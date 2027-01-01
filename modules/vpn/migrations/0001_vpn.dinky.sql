-- Walkabout VPN Module v0.1.0 - Base DinkyDB Schema (upgraded to v0.2.0 by 0002_vpn_v2.php)

CREATE TABLE IF NOT EXISTS vpn_peers (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    user_id INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    assigned_ip TEXT NOT NULL,
    tunnel_mode TEXT NOT NULL DEFAULT 'split',
    is_revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_peers_public_key ON vpn_peers (public_key);
CREATE INDEX IF NOT EXISTS idx_vpn_peers_user_id ON vpn_peers (user_id);

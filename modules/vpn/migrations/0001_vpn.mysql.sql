-- Walkabout VPN Module v0.1.0 (MariaDB / InnoDB)

CREATE TABLE IF NOT EXISTS vpn_peers (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL,
    device_name VARCHAR(120) NOT NULL,
    public_key VARCHAR(64) NOT NULL,
    assigned_ip VARCHAR(45) NOT NULL,
    tunnel_mode VARCHAR(16) NOT NULL DEFAULT 'split',
    is_revoked TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_vpn_peers_public_key (public_key),
    KEY idx_vpn_peers_user_id (user_id),
    CONSTRAINT fk_vpn_peers_users FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

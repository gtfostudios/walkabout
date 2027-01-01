-- Walkabout Bunyip DNS Module v0.2.0 - MariaDB / InnoDB Schema

CREATE TABLE IF NOT EXISTS bunyip_nodes (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    role VARCHAR(16) NOT NULL DEFAULT 'standalone',
    base_url VARCHAR(255) NOT NULL,
    api_token_enc VARCHAR(2048) NOT NULL DEFAULT '',
    verify_tls TINYINT(1) NOT NULL DEFAULT 1,
    is_enabled TINYINT(1) NOT NULL DEFAULT 1,
    sort_order INT NOT NULL DEFAULT 10,
    last_seen_at DATETIME NULL,
    last_error VARCHAR(512) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE KEY uq_bunyip_nodes_base_url (base_url),
    KEY idx_bunyip_nodes_enabled_sort (is_enabled, sort_order, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS bunyip_settings (
    setting_key VARCHAR(128) PRIMARY KEY,
    setting_value VARCHAR(2048) NOT NULL DEFAULT '',
    updated_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

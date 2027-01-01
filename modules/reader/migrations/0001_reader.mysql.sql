-- Walkabout Reader Module v0.2.0 (MariaDB / InnoDB)

CREATE TABLE IF NOT EXISTS reader_sources (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    feed_url VARCHAR(512) NOT NULL,
    title VARCHAR(255) NOT NULL DEFAULT '',
    site_url VARCHAR(512) NOT NULL DEFAULT '',
    format VARCHAR(24) NOT NULL DEFAULT 'rss',
    last_fetched_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_reader_sources_feed_url (feed_url(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS reader_subscriptions (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL,
    source_id INT UNSIGNED NOT NULL,
    folder_name VARCHAR(120) NOT NULL DEFAULT '',
    custom_title VARCHAR(191) NOT NULL DEFAULT '',
    is_muted TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_reader_subs_user_source (user_id, source_id),
    KEY idx_reader_subs_source_id (source_id),
    KEY idx_reader_subs_user_folder (user_id, folder_name),
    CONSTRAINT fk_reader_subs_users FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_reader_subs_sources FOREIGN KEY (source_id) REFERENCES reader_sources (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS reader_items (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    source_id INT UNSIGNED NOT NULL,
    guid VARCHAR(255) NOT NULL,
    title VARCHAR(255) NOT NULL,
    link_url VARCHAR(512) NOT NULL DEFAULT '',
    summary MEDIUMTEXT NOT NULL,
    published_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_reader_items_source_guid (source_id, guid(191)),
    KEY idx_reader_items_source_published (source_id, published_at),
    CONSTRAINT fk_reader_items_sources FOREIGN KEY (source_id) REFERENCES reader_sources (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS reader_item_states (
    user_id INT UNSIGNED NOT NULL,
    item_id BIGINT UNSIGNED NOT NULL,
    is_read TINYINT(1) NOT NULL DEFAULT 0,
    is_starred TINYINT(1) NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL,
    PRIMARY KEY (user_id, item_id),
    KEY idx_reader_states_item_id (item_id),
    KEY idx_reader_states_user_read (user_id, is_read, item_id),
    KEY idx_reader_states_user_starred (user_id, is_starred, item_id),
    CONSTRAINT fk_reader_states_users FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_reader_states_items FOREIGN KEY (item_id) REFERENCES reader_items (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

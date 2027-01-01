-- Walkabout Reader Module v0.2.0 (Native DinkyDB Schema)

CREATE TABLE IF NOT EXISTS reader_sources (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    feed_url TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    site_url TEXT NOT NULL DEFAULT '',
    format TEXT NOT NULL DEFAULT 'rss',
    last_fetched_at TEXT,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_reader_sources_feed_url ON reader_sources (feed_url);

CREATE TABLE IF NOT EXISTS reader_subscriptions (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    user_id INTEGER NOT NULL,
    source_id INTEGER NOT NULL,
    folder_name TEXT NOT NULL DEFAULT '',
    custom_title TEXT NOT NULL DEFAULT '',
    is_muted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (source_id) REFERENCES reader_sources (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_reader_subs_user_source ON reader_subscriptions (user_id, source_id);
CREATE INDEX IF NOT EXISTS idx_reader_subs_source_id ON reader_subscriptions (source_id);
CREATE INDEX IF NOT EXISTS idx_reader_subs_user_folder ON reader_subscriptions (user_id, folder_name);

CREATE TABLE IF NOT EXISTS reader_items (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    source_id INTEGER NOT NULL,
    guid TEXT NOT NULL,
    title TEXT NOT NULL,
    link_url TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (source_id) REFERENCES reader_sources (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_reader_items_source_guid ON reader_items (source_id, guid);
CREATE INDEX IF NOT EXISTS idx_reader_items_source_published ON reader_items (source_id, published_at);

CREATE TABLE IF NOT EXISTS reader_item_states (
    user_id INTEGER NOT NULL,
    item_id INTEGER NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    is_starred INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (user_id, item_id),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (item_id) REFERENCES reader_items (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_reader_states_item_id ON reader_item_states (item_id);
CREATE INDEX IF NOT EXISTS idx_reader_states_user_read ON reader_item_states (user_id, is_read, item_id);
CREATE INDEX IF NOT EXISTS idx_reader_states_user_starred ON reader_item_states (user_id, is_starred, item_id);

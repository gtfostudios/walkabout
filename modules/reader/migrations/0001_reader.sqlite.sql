-- Walkabout Reader Module v0.1.0 (SQLite STRICT)

CREATE TABLE IF NOT EXISTS reader_sources (
    id INTEGER PRIMARY KEY,
    feed_url TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    site_url TEXT NOT NULL DEFAULT '',
    format TEXT NOT NULL DEFAULT 'rss',
    last_fetched_at TEXT,
    created_at TEXT NOT NULL
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_reader_sources_feed_url ON reader_sources (feed_url);

CREATE TABLE IF NOT EXISTS reader_subscriptions (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    source_id INTEGER NOT NULL,
    folder_name TEXT NOT NULL DEFAULT '',
    custom_title TEXT NOT NULL DEFAULT '',
    is_muted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (source_id) REFERENCES reader_sources (id) ON DELETE CASCADE
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_reader_subs_user_source ON reader_subscriptions (user_id, source_id);
CREATE INDEX IF NOT EXISTS idx_reader_subs_source_id ON reader_subscriptions (source_id);

CREATE TABLE IF NOT EXISTS reader_items (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL,
    guid TEXT NOT NULL,
    title TEXT NOT NULL,
    link_url TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (source_id) REFERENCES reader_sources (id) ON DELETE CASCADE
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_reader_items_source_guid ON reader_items (source_id, guid);
CREATE INDEX IF NOT EXISTS idx_reader_items_source_published ON reader_items (source_id, published_at);

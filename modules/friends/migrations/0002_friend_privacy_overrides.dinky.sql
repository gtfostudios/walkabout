-- Walkabout Friends Module v0.2.2 - Native DinkyDB Schema
-- Extension-owned sidecar table for per-friend privacy overrides.

CREATE TABLE IF NOT EXISTS friend_privacy_overrides (
    user_id INTEGER NOT NULL,
    friend_user_id INTEGER NOT NULL,
    show_online_status INTEGER NOT NULL DEFAULT 1,
    allow_direct_messages INTEGER NOT NULL DEFAULT 1,
    show_activity INTEGER NOT NULL DEFAULT 1,
    muted INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (user_id, friend_user_id),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (friend_user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_friend_privacy_friend ON friend_privacy_overrides (friend_user_id);

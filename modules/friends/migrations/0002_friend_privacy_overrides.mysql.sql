-- Walkabout Friends Module v0.2.2 (MariaDB / InnoDB)
-- Extension-owned sidecar table for per-friend privacy overrides.

CREATE TABLE IF NOT EXISTS friend_privacy_overrides (
    user_id INT UNSIGNED NOT NULL,
    friend_user_id INT UNSIGNED NOT NULL,
    show_online_status TINYINT(1) NOT NULL DEFAULT 1,
    allow_direct_messages TINYINT(1) NOT NULL DEFAULT 1,
    show_activity TINYINT(1) NOT NULL DEFAULT 1,
    muted TINYINT(1) NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL,
    PRIMARY KEY (user_id, friend_user_id),
    KEY idx_friend_privacy_friend (friend_user_id),
    CONSTRAINT fk_friend_privacy_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_friend_privacy_friend FOREIGN KEY (friend_user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

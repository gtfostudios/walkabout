-- Walkabout Friends Module v0.2.0 - Native DinkyDB Schema

CREATE TABLE IF NOT EXISTS user_friends (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    user_id INTEGER NOT NULL,
    friend_user_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (friend_user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_user_friends_pair ON user_friends (user_id, friend_user_id);
CREATE INDEX IF NOT EXISTS idx_user_friends_friend_status ON user_friends (friend_user_id, status);
CREATE INDEX IF NOT EXISTS idx_user_friends_user_status ON user_friends (user_id, status);

CREATE TABLE IF NOT EXISTS user_blocks (
    user_id INTEGER NOT NULL,
    blocked_user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, blocked_user_id),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (blocked_user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_blocks_blocked_user_id ON user_blocks (blocked_user_id);

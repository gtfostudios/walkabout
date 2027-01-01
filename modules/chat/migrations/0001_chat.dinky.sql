-- Walkabout Chat Module v0.2.0 - Pure Human Messaging & WebRTC Calls (DinkyDB)

CREATE TABLE IF NOT EXISTS chat_threads (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    thread_type TEXT NOT NULL DEFAULT 'dm',
    title TEXT NOT NULL DEFAULT '',
    created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_chat_threads_created_by ON chat_threads (created_by);

CREATE TABLE IF NOT EXISTS chat_members (
    thread_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    role TEXT NOT NULL DEFAULT 'member',
    last_read_message_id INTEGER,
    joined_at TEXT NOT NULL,
    PRIMARY KEY (thread_id, user_id),
    FOREIGN KEY (thread_id) REFERENCES chat_threads (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_chat_members_user_id ON chat_members (user_id);

CREATE TABLE IF NOT EXISTS chat_messages (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    thread_id INTEGER NOT NULL,
    sender_type TEXT NOT NULL DEFAULT 'user',
    sender_user_id INTEGER,
    body TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    edited_at TEXT,
    deleted_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (thread_id) REFERENCES chat_threads (id) ON DELETE CASCADE,
    FOREIGN KEY (sender_user_id) REFERENCES users (id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_messages_thread_id_created ON chat_messages (thread_id, created_at);
CREATE INDEX IF NOT EXISTS idx_chat_messages_sender_user_id ON chat_messages (sender_user_id);

CREATE TABLE IF NOT EXISTS chat_reactions (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    message_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    emoji TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (message_id) REFERENCES chat_messages (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_chat_reactions_msg_user_emoji ON chat_reactions (message_id, user_id, emoji);
CREATE INDEX IF NOT EXISTS idx_chat_reactions_user_id ON chat_reactions (user_id);

CREATE TABLE IF NOT EXISTS chat_calls (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    thread_id INTEGER NOT NULL,
    caller_user_id INTEGER NOT NULL,
    call_type TEXT NOT NULL DEFAULT 'audio',
    status TEXT NOT NULL DEFAULT 'ringing',
    started_at TEXT NOT NULL,
    ended_at TEXT,
    FOREIGN KEY (thread_id) REFERENCES chat_threads (id) ON DELETE CASCADE,
    FOREIGN KEY (caller_user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_chat_calls_thread_id_started ON chat_calls (thread_id, started_at);
CREATE INDEX IF NOT EXISTS idx_chat_calls_caller_user_id ON chat_calls (caller_user_id);

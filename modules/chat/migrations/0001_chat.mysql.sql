-- Walkabout Chat Module v0.1.0 — Pure Human Messaging & WebRTC Calls (MariaDB / InnoDB)

CREATE TABLE IF NOT EXISTS chat_threads (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    thread_type VARCHAR(16) NOT NULL DEFAULT 'dm',
    title VARCHAR(160) NOT NULL DEFAULT '',
    created_by INT UNSIGNED NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    KEY idx_chat_threads_created_by (created_by),
    CONSTRAINT fk_chat_threads_users FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS chat_members (
    thread_id INT UNSIGNED NOT NULL,
    user_id INT UNSIGNED NOT NULL,
    role VARCHAR(24) NOT NULL DEFAULT 'member',
    last_read_message_id BIGINT UNSIGNED NULL,
    joined_at DATETIME NOT NULL,
    PRIMARY KEY (thread_id, user_id),
    KEY idx_chat_members_user_id (user_id),
    CONSTRAINT fk_chat_members_threads FOREIGN KEY (thread_id) REFERENCES chat_threads (id) ON DELETE CASCADE,
    CONSTRAINT fk_chat_members_users FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS chat_messages (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    thread_id INT UNSIGNED NOT NULL,
    sender_type VARCHAR(16) NOT NULL DEFAULT 'user',
    sender_user_id INT UNSIGNED NULL,
    body MEDIUMTEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    edited_at DATETIME NULL,
    deleted_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    KEY idx_chat_messages_thread_id_created (thread_id, created_at),
    KEY idx_chat_messages_sender_user_id (sender_user_id),
    CONSTRAINT fk_chat_messages_threads FOREIGN KEY (thread_id) REFERENCES chat_threads (id) ON DELETE CASCADE,
    CONSTRAINT fk_chat_messages_users FOREIGN KEY (sender_user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS chat_reactions (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    message_id BIGINT UNSIGNED NOT NULL,
    user_id INT UNSIGNED NOT NULL,
    emoji VARCHAR(32) NOT NULL,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_chat_reactions_msg_user_emoji (message_id, user_id, emoji),
    KEY idx_chat_reactions_user_id (user_id),
    CONSTRAINT fk_chat_reactions_messages FOREIGN KEY (message_id) REFERENCES chat_messages (id) ON DELETE CASCADE,
    CONSTRAINT fk_chat_reactions_users FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS chat_calls (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    thread_id INT UNSIGNED NOT NULL,
    caller_user_id INT UNSIGNED NOT NULL,
    call_type VARCHAR(16) NOT NULL DEFAULT 'audio',
    status VARCHAR(24) NOT NULL DEFAULT 'ringing',
    started_at DATETIME NOT NULL,
    ended_at DATETIME NULL,
    KEY idx_chat_calls_thread_id_started (thread_id, started_at),
    KEY idx_chat_calls_caller_user_id (caller_user_id),
    CONSTRAINT fk_chat_calls_threads FOREIGN KEY (thread_id) REFERENCES chat_threads (id) ON DELETE CASCADE,
    CONSTRAINT fk_chat_calls_users FOREIGN KEY (caller_user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

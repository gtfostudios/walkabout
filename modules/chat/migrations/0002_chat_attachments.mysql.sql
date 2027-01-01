-- Walkabout Chat Module v0.2.2 - Media Attachments (MariaDB / InnoDB)

CREATE TABLE IF NOT EXISTS chat_attachments (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    thread_id INT UNSIGNED NOT NULL,
    message_id BIGINT UNSIGNED NOT NULL,
    uploader_user_id INT UNSIGNED NULL,
    storage_filename VARCHAR(255) NOT NULL,
    original_name VARCHAR(255) NOT NULL,
    mime_type VARCHAR(127) NOT NULL,
    file_size BIGINT UNSIGNED NOT NULL,
    is_image TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    KEY idx_chat_attachments_message_id (message_id),
    KEY idx_chat_attachments_thread_id (thread_id),
    KEY idx_chat_attachments_uploader (uploader_user_id),
    CONSTRAINT fk_chat_attachments_threads FOREIGN KEY (thread_id) REFERENCES chat_threads (id) ON DELETE CASCADE,
    CONSTRAINT fk_chat_attachments_messages FOREIGN KEY (message_id) REFERENCES chat_messages (id) ON DELETE CASCADE,
    CONSTRAINT fk_chat_attachments_users FOREIGN KEY (uploader_user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

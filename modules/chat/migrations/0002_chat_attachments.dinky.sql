-- Walkabout Chat Module v0.2.2 - Media Attachments (DinkyDB)

CREATE TABLE IF NOT EXISTS chat_attachments (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    thread_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    uploader_user_id INTEGER,
    storage_filename TEXT NOT NULL,
    original_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    is_image INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (thread_id) REFERENCES chat_threads (id) ON DELETE CASCADE,
    FOREIGN KEY (message_id) REFERENCES chat_messages (id) ON DELETE CASCADE,
    FOREIGN KEY (uploader_user_id) REFERENCES users (id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_attachments_message_id ON chat_attachments (message_id);
CREATE INDEX IF NOT EXISTS idx_chat_attachments_thread_id ON chat_attachments (thread_id);
CREATE INDEX IF NOT EXISTS idx_chat_attachments_uploader ON chat_attachments (uploader_user_id);

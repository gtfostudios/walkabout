<?php

declare(strict_types=1);

namespace WalkaboutExt\Torrents\Migrations;

use App\Core\Database\DinkyConnection;
use PDO;

/**
 * Walkabout Torrents (`dinkybt`) v0.1.0 portable schema migration (DinkyDB, SQLite, MariaDB/MySQL).
 */
final class TorrentsInit
{
    private PDO|DinkyConnection $pdo;

    public function __construct(PDO|DinkyConnection $pdo)
    {
        $this->pdo = $pdo;
    }

    public function up(): void
    {
        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS torrents_settings (
                setting_key VARCHAR(128) PRIMARY KEY,
                setting_value TEXT NOT NULL,
                updated_at VARCHAR(32) NOT NULL
            )'
        );
    }

    public function down(): void
    {
        $this->pdo->exec('DROP TABLE IF EXISTS torrents_settings');
    }
}

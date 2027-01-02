<?php

declare(strict_types=1);

namespace WalkaboutExt\Torrents;

use App\Core\Database;
use App\Core\Database\DinkyConnection;
use PDO;

/**
 * Portable multi-engine repository (DinkyDB, SQLite, MariaDB/MySQL) for Torrents module settings.
 */
final class TorrentsRepository
{
    private PDO|DinkyConnection|null $db;

    public function __construct(PDO|DinkyConnection|null $db = null)
    {
        $this->db = $db;
    }

    private function db(): PDO|DinkyConnection
    {
        return $this->db ?? Database::getInstance();
    }

    public function getSetting(string $key, string $default = ''): string
    {
        $stmt = $this->db()->prepare(
            'SELECT setting_value FROM torrents_settings WHERE setting_key = ? LIMIT 1'
        );
        $stmt->execute([$key]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (is_array($row) && isset($row['setting_value'])) {
            return (string)$row['setting_value'];
        }
        return $default;
    }

    public function setSetting(string $key, string $value): void
    {
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $check = $this->db()->prepare(
            'SELECT setting_key FROM torrents_settings WHERE setting_key = ? LIMIT 1'
        );
        $check->execute([$key]);
        if ($check->fetch(PDO::FETCH_ASSOC) !== false) {
            $upd = $this->db()->prepare(
                'UPDATE torrents_settings SET setting_value = ?, updated_at = ? WHERE setting_key = ?'
            );
            $upd->execute([$value, $now, $key]);
            return;
        }
        $ins = $this->db()->prepare(
            'INSERT INTO torrents_settings (setting_key, setting_value, updated_at) VALUES (?, ?, ?)'
        );
        $ins->execute([$key, $value, $now]);
    }

    /** @return array<string, string> */
    public function allSettings(): array
    {
        $stmt = $this->db()->query('SELECT setting_key, setting_value FROM torrents_settings');
        $rows = $stmt !== false ? $stmt->fetchAll(PDO::FETCH_ASSOC) : [];
        $out = [];
        foreach ($rows as $row) {
            if (is_array($row) && isset($row['setting_key'])) {
                $out[(string)$row['setting_key']] = (string)($row['setting_value'] ?? '');
            }
        }
        return $out;
    }
}

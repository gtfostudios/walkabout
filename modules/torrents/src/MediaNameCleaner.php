<?php

declare(strict_types=1);

namespace WalkaboutExt\Torrents;

/**
 * Flix-derived release-name and media filename cleaner for Walkabout Torrents.
 *
 * Strips scene/P2P bracket tags, codecs, resolution, audio, and release group suffixes
 * (e.g. `Hadestown The Musical (2026) [1080p] [WEBRip] [x265] [10bit] [5.1] [YTS.GG - YTS.BZ]`
 * -> `Hadestown The Musical (2026)` + extracted quality tags `['1080p', 'WEBRip', 'x265']`).
 * Non-media or untagged names (info-hashes, Linux ISOs, archives) are returned untouched.
 */
final class MediaNameCleaner
{
    /** @var list<string> */
    private const VIDEO_EXTS = ['mp4', 'mkv', 'avi', 'mov', 'm4v', 'webm', 'ts'];

    /** @var list<string> */
    private const SUBTITLE_EXTS = ['srt', 'vtt', 'ass', 'ssa', 'sub'];

    /**
     * Parses a raw torrent display name into a clean title and extracted media quality tags.
     *
     * @return array{display: string, raw: string, cleaned: bool, year: ?int, tags: list<string>}
     */
    public static function cleanTorrentName(string $raw): array
    {
        $trimmed = trim($raw);
        if ($trimmed === '' || preg_match('/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i', $trimmed) === 1) {
            return ['display' => $trimmed, 'raw' => $trimmed, 'cleaned' => false, 'year' => null, 'tags' => []];
        }

        // Skip obvious OS images / archives / software packages without media tags.
        if (preg_match('/\.(?:iso|img|tar|gz|xz|zst|zip|7z|deb|rpm|exe|msi|dmg|apk)$/i', $trimmed) === 1) {
            return ['display' => $trimmed, 'raw' => $trimmed, 'cleaned' => false, 'year' => null, 'tags' => []];
        }

        $tags = self::extractQualityTags($trimmed);

        // Strip video extension if single-file torrent name includes one.
        $stem = preg_replace('/\.(?:mp4|mkv|avi|mov|m4v|webm|ts)$/i', '', $trimmed) ?? $trimmed;

        // 1. TV episode pattern: S01E02 or 1x02
        if (preg_match('/^(.+?)[\s._-]+(?:S(\d{1,2})\s*E(\d{1,3})|(\d{1,2})x(\d{1,3}))\b(.*)$/i', $stem, $m) === 1) {
            $show = self::stripReleaseNoise($m[1]);
            $season = (int)($m[2] !== '' ? $m[2] : $m[4]);
            $episode = (int)($m[3] !== '' ? $m[3] : $m[5]);
            $tail = self::stripReleaseNoise($m[6]);
            if ($show !== '') {
                $display = sprintf('%s S%02dE%02d%s', $show, $season, $episode, $tail !== '' ? ' — ' . $tail : '');
                return [
                    'display' => $display,
                    'raw' => $trimmed,
                    'cleaned' => $display !== $trimmed,
                    'year' => null,
                    'tags' => $tags,
                ];
            }
        }

        // 2. Movie / Special with (YYYY), [YYYY], or bare YYYY before release tags
        $year = null;
        $titlePart = $stem;
        if (preg_match('/^(.+?)\s*[\(\[]\s*(19\d{2}|20\d{2})\s*[\)\]]/', $stem, $m) === 1) {
            $titlePart = $m[1];
            $year = (int)$m[2];
        } elseif (preg_match('/^(.+?)[\s._-]+(19\d{2}|20\d{2})(?:[\s._\-\[\(]|$)/', $stem, $m) === 1) {
            $titlePart = $m[1];
            $year = (int)$m[2];
        }

        $cleanTitle = self::stripReleaseNoise($titlePart);
        if ($cleanTitle === '') {
            return ['display' => $trimmed, 'raw' => $trimmed, 'cleaned' => false, 'year' => null, 'tags' => $tags];
        }

        // Only rewrite if we extracted a year or stripped release tags/brackets (avoid mangling plain names).
        $display = $year !== null ? ($cleanTitle . ' (' . $year . ')') : $cleanTitle;
        $didClean = ($display !== $trimmed) && ($year !== null || $tags !== [] || str_contains($trimmed, '['));

        return [
            'display' => $didClean ? $display : $trimmed,
            'raw' => $trimmed,
            'cleaned' => $didClean,
            'year' => $year,
            'tags' => $tags,
        ];
    }

    /**
     * Cleans a single video or subtitle filename for preview (preserving subfolders like `Subs/`).
     */
    public static function cleanMediaFilename(string $relPath, ?string $parentCleanTitle = null): string
    {
        $normalized = str_replace('\\', '/', trim($relPath));
        if ($normalized === '') {
            return '';
        }
        $parts = explode('/', $normalized);
        $file = array_pop($parts);
        $ext = strtolower(pathinfo($file, PATHINFO_EXTENSION));

        // Only clean video files and top-level companion subtitles; leave images/Subs/* intact.
        if (!in_array($ext, self::VIDEO_EXTS, true) && !in_array($ext, self::SUBTITLE_EXTS, true)) {
            return $file;
        }
        if (in_array($ext, self::SUBTITLE_EXTS, true) && count($parts) > 1) {
            return implode('/', array_slice($parts, 1)) . '/' . $file;
        }

        $parsed = self::cleanTorrentName($file);
        if ($parsed['cleaned']) {
            return $parsed['display'] . '.' . $ext;
        }
        if ($parentCleanTitle !== null && $parentCleanTitle !== '' && in_array($ext, self::VIDEO_EXTS, true)) {
            return $parentCleanTitle . '.' . $ext;
        }
        return $file;
    }

    /** @return list<string> */
    public static function extractQualityTags(string $raw): array
    {
        $found = [];
        $patterns = [
            '/\b(2160p|4K|UHD|1080p|720p|480p)\b/i',
            '/\b(BluRay|BDRip|BRRip|WEB-DL|WEBRip|HDRip|REMUX|DVDRip)\b/i',
            '/\b(x265|HEVC|H\.?265|x264|H\.?264|AV1)\b/i',
            '/\b(10bit|HDR10\+?|HDR|Dolby[\s.]?Vision|DV)\b/i',
        ];
        foreach ($patterns as $pat) {
            if (preg_match($pat, $raw, $m) === 1) {
                $tok = $m[1];
                $upper = strtoupper($tok);
                $label = match ($upper) {
                    '4K', 'UHD' => '4K',
                    'BLURAY' => 'BluRay',
                    'WEBRIP' => 'WEBRip',
                    'WEB-DL' => 'WEB-DL',
                    'HEVC', 'H265', 'H.265' => 'x265',
                    'H264', 'H.264' => 'x264',
                    '10BIT' => '10bit',
                    default => $tok,
                };
                if (!in_array($label, $found, true)) {
                    $found[] = $label;
                }
            }
        }
        return array_slice($found, 0, 3);
    }

    private static function stripReleaseNoise(string $raw): string
    {
        // Remove trailing or inline bracketed release metadata blocks like [1080p] [WEBRip] [YTS.GG - YTS.BZ].
        $clean = preg_replace('/\[[^\]]*\]/', ' ', $raw) ?? $raw;
        $clean = str_replace(['_', '.'], ' ', $clean);
        // Strip everything starting at the first recognized release codec/source/resolution token.
        $clean = preg_replace(
            '/\b(2160p|1080p|720p|480p|4k|uhd|bluray|bdrip|brrip|webrip|web[\s-]?dl|hdrip|remux|dvdrip|x264|x265|hevc|h264|h265|av1|10bit|8bit|hdr10|hdr|aac\d*|eac3|ac3|ddp\d*|dts|atmos|5\s*1|7\s*1|proper|repack|yts|yify|rarbg|ettv|eztv|galaxyrg)\b.*$/i',
            '',
            $clean
        ) ?? $clean;
        // Strip region/edition parentheticals from Flix MediaVaultService::cleanTitle().
        $clean = preg_replace(
            '/\s*[\(\[]\s*(UK|US|AU|NZ|CA|Extended|Unrated|Remastered|Director\'?s?\s*Cut|Theatrical|Special\s*Edition|Complete)\s*[\)\]]/i',
            '',
            $clean
        ) ?? $clean;
        $clean = preg_replace('/\s+/', ' ', trim($clean)) ?? trim($clean);
        return trim($clean, " -–—.");
    }
}

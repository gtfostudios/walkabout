<?php

declare(strict_types=1);

namespace WalkaboutExt\Reader;

/**
 * Curated starter catalog of public RSS, Atom, and JSON feeds for the Reader Discover experience.
 *
 * Strictly public, well-known feeds grouped into generic categories so new users can subscribe
 * in one click without needing to know feed URLs upfront.
 */
final class DiscoverCatalog
{
    /**
     * Ordered category definitions (`slug` => display label).
     *
     * @return list<array{slug: string, label: string}>
     */
    public static function categories(): array
    {
        return [
            ['slug' => 'tech', 'label' => 'Tech'],
            ['slug' => 'open-source', 'label' => 'Open Source'],
            ['slug' => 'science', 'label' => 'Science'],
            ['slug' => 'design', 'label' => 'Design'],
            ['slug' => 'world-news', 'label' => 'World News'],
        ];
    }

    /**
     * Full list of curated public starter feeds.
     *
     * @return list<array{
     *   id: string,
     *   title: string,
     *   category: string,
     *   category_label: string,
     *   feed_url: string,
     *   site_url: string,
     *   description: string,
     *   format: string
     * }>
     */
    public static function all(): array
    {
        return [
            // Tech
            [
                'id' => 'hacker-news',
                'title' => 'Hacker News Frontpage',
                'category' => 'tech',
                'category_label' => 'Tech',
                'feed_url' => 'https://hnrss.org/frontpage',
                'site_url' => 'https://news.ycombinator.com',
                'description' => 'Community-curated software, startup, and computing discussions.',
                'format' => 'rss',
            ],
            [
                'id' => 'ars-technica',
                'title' => 'Ars Technica',
                'category' => 'tech',
                'category_label' => 'Tech',
                'feed_url' => 'https://feeds.arstechnica.com/arstechnica/index',
                'site_url' => 'https://arstechnica.com',
                'description' => 'In-depth technology reporting, hardware reviews, and policy analysis.',
                'format' => 'rss',
            ],
            [
                'id' => 'the-verge',
                'title' => 'The Verge',
                'category' => 'tech',
                'category_label' => 'Tech',
                'feed_url' => 'https://www.theverge.com/rss/index.xml',
                'site_url' => 'https://www.theverge.com',
                'description' => 'Consumer electronics, platforms, and digital culture coverage.',
                'format' => 'atom',
            ],
            [
                'id' => 'ieee-spectrum',
                'title' => 'IEEE Spectrum',
                'category' => 'tech',
                'category_label' => 'Tech',
                'feed_url' => 'https://spectrum.ieee.org/feeds/feed.rss',
                'site_url' => 'https://spectrum.ieee.org',
                'description' => 'Engineering news across computing, semiconductors, robotics, and energy.',
                'format' => 'rss',
            ],
            [
                'id' => 'wired',
                'title' => 'WIRED',
                'category' => 'tech',
                'category_label' => 'Tech',
                'feed_url' => 'https://www.wired.com/feed/rss',
                'site_url' => 'https://www.wired.com',
                'description' => 'Long-form reporting on technology, security, and emerging trends.',
                'format' => 'rss',
            ],

            // Open Source
            [
                'id' => 'lwn',
                'title' => 'LWN.net',
                'category' => 'open-source',
                'category_label' => 'Open Source',
                'feed_url' => 'https://lwn.net/headlines/rss',
                'site_url' => 'https://lwn.net',
                'description' => 'Linux kernel, free software ecosystems, and security engineering.',
                'format' => 'rss',
            ],
            [
                'id' => 'github-blog',
                'title' => 'The GitHub Blog',
                'category' => 'open-source',
                'category_label' => 'Open Source',
                'feed_url' => 'https://github.blog/feed/',
                'site_url' => 'https://github.blog',
                'description' => 'Engineering updates, open-source spotlights, and developer tooling.',
                'format' => 'rss',
            ],
            [
                'id' => 'rust-blog',
                'title' => 'Rust Blog',
                'category' => 'open-source',
                'category_label' => 'Open Source',
                'feed_url' => 'https://blog.rust-lang.org/feed.xml',
                'site_url' => 'https://blog.rust-lang.org',
                'description' => 'Official announcements, release notes, and roadmap posts for Rust.',
                'format' => 'atom',
            ],
            [
                'id' => 'php-releases',
                'title' => 'PHP News & Releases',
                'category' => 'open-source',
                'category_label' => 'Open Source',
                'feed_url' => 'https://www.php.net/releases/feed.php',
                'site_url' => 'https://www.php.net',
                'description' => 'Official PHP runtime release notes and maintenance announcements.',
                'format' => 'atom',
            ],
            [
                'id' => 'mozilla-hacks',
                'title' => 'Mozilla Hacks',
                'category' => 'open-source',
                'category_label' => 'Open Source',
                'feed_url' => 'https://hacks.mozilla.org/feed/',
                'site_url' => 'https://hacks.mozilla.org',
                'description' => 'Web standards, browser internals, WebAssembly, and open web engineering.',
                'format' => 'rss',
            ],

            // Science
            [
                'id' => 'nasa-breaking',
                'title' => 'NASA Breaking News',
                'category' => 'science',
                'category_label' => 'Science',
                'feed_url' => 'https://www.nasa.gov/rss/dyn/breaking_news.rss',
                'site_url' => 'https://www.nasa.gov',
                'description' => 'Spaceflight milestones, planetary missions, and astronomy updates.',
                'format' => 'rss',
            ],
            [
                'id' => 'quanta-magazine',
                'title' => 'Quanta Magazine',
                'category' => 'science',
                'category_label' => 'Science',
                'feed_url' => 'https://api.quantamagazine.org/feed/',
                'site_url' => 'https://www.quantamagazine.org',
                'description' => 'Accessible journalism on mathematics, physics, biology, and computer science.',
                'format' => 'rss',
            ],
            [
                'id' => 'nature-news',
                'title' => 'Nature',
                'category' => 'science',
                'category_label' => 'Science',
                'feed_url' => 'https://www.nature.com/nature.rss',
                'site_url' => 'https://www.nature.com',
                'description' => 'Peer-reviewed breakthroughs and global scientific research reporting.',
                'format' => 'rss',
            ],
            [
                'id' => 'sciencedaily',
                'title' => 'ScienceDaily',
                'category' => 'science',
                'category_label' => 'Science',
                'feed_url' => 'https://www.sciencedaily.com/rss/top/science.xml',
                'site_url' => 'https://www.sciencedaily.com',
                'description' => 'Daily summaries of university and laboratory research discoveries.',
                'format' => 'rss',
            ],

            // Design
            [
                'id' => 'smashing-magazine',
                'title' => 'Smashing Magazine',
                'category' => 'design',
                'category_label' => 'Design',
                'feed_url' => 'https://www.smashingmagazine.com/feed/',
                'site_url' => 'https://www.smashingmagazine.com',
                'description' => 'Practical guides for UX design, CSS architecture, and accessibility.',
                'format' => 'rss',
            ],
            [
                'id' => 'css-tricks',
                'title' => 'CSS-Tricks',
                'category' => 'design',
                'category_label' => 'Design',
                'feed_url' => 'https://css-tricks.com/feed/',
                'site_url' => 'https://css-tricks.com',
                'description' => 'Front-end layout patterns, modern CSS techniques, and UI craftsmanship.',
                'format' => 'rss',
            ],
            [
                'id' => 'a-list-apart',
                'title' => 'A List Apart',
                'category' => 'design',
                'category_label' => 'Design',
                'feed_url' => 'https://alistapart.com/main/feed/',
                'site_url' => 'https://alistapart.com',
                'description' => 'Essays on web design, typography, content strategy, and standards.',
                'format' => 'rss',
            ],
            [
                'id' => 'sidebar-io',
                'title' => 'Sidebar',
                'category' => 'design',
                'category_label' => 'Design',
                'feed_url' => 'https://sidebar.io/feed.xml',
                'site_url' => 'https://sidebar.io',
                'description' => 'Curated daily links for product designers and front-end engineers.',
                'format' => 'rss',
            ],

            // World News
            [
                'id' => 'bbc-world',
                'title' => 'BBC World News',
                'category' => 'world-news',
                'category_label' => 'World News',
                'feed_url' => 'https://feeds.bbci.co.uk/news/world/rss.xml',
                'site_url' => 'https://www.bbc.com/news/world',
                'description' => 'International headlines and correspondents reporting from around the globe.',
                'format' => 'rss',
            ],
            [
                'id' => 'npr-news',
                'title' => 'NPR News',
                'category' => 'world-news',
                'category_label' => 'World News',
                'feed_url' => 'https://feeds.npr.org/1001/rss.xml',
                'site_url' => 'https://www.npr.org/sections/news/',
                'description' => 'Public radio journalism covering world events, economy, and culture.',
                'format' => 'rss',
            ],
            [
                'id' => 'guardian-world',
                'title' => 'The Guardian World',
                'category' => 'world-news',
                'category_label' => 'World News',
                'feed_url' => 'https://www.theguardian.com/world/rss',
                'site_url' => 'https://www.theguardian.com/world',
                'description' => 'Global news, investigative features, and international affairs.',
                'format' => 'rss',
            ],
            [
                'id' => 'al-jazeera',
                'title' => 'Al Jazeera English',
                'category' => 'world-news',
                'category_label' => 'World News',
                'feed_url' => 'https://www.aljazeera.com/xml/rss/all.xml',
                'site_url' => 'https://www.aljazeera.com',
                'description' => 'Global breaking news and regional analysis across continents.',
                'format' => 'rss',
            ],
        ];
    }

    /**
     * Filter catalog feeds by category slug and/or search query, annotating subscribed state.
     *
     * @param list<string> $subscribedUrls
     * @return list<array<string, mixed>>
     */
    public static function filter(string $category = '', string $query = '', array $subscribedUrls = []): array
    {
        $cat = strtolower(trim($category));
        $needle = mb_strtolower(trim($query));

        $subSet = [];
        foreach ($subscribedUrls as $url) {
            $norm = self::normalizeUrl($url);
            if ($norm !== '') {
                $subSet[$norm] = true;
            }
        }

        $out = [];
        foreach (self::all() as $entry) {
            if ($cat !== '' && $cat !== 'all' && $entry['category'] !== $cat) {
                continue;
            }
            if ($needle !== '') {
                $haystack = mb_strtolower(
                    $entry['title'] . ' ' . $entry['description'] . ' ' . $entry['category_label'] . ' ' . $entry['feed_url']
                );
                if (!str_contains($haystack, $needle)) {
                    continue;
                }
            }
            $entry['subscribed'] = isset($subSet[self::normalizeUrl($entry['feed_url'])]);
            $out[] = $entry;
        }

        return $out;
    }

    private static function normalizeUrl(string $url): string
    {
        $trimmed = strtolower(trim($url));
        return rtrim($trimmed, '/');
    }
}

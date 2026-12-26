# Walkabout Extension Developer & AI Agent Guide (`AGENTS.md`)

Use this file when building or maintaining extensions under `extensions/<slug>/` for Walkabout.

## 1. Immutable Boundary (What You Can and Cannot Edit)

- **DO NOT edit** `walkabout-core.phar` or anything inside `current/`. Core is replaced atomically during `walkabout update`.
- **DO build** inside `extensions/<slug>/`. Your routes, views, migrations, assets, and CLI commands live there and survive every Core update.
- **Database rule:** An extension must own its own tables (`extensions/<slug>/migrations/`) and must never `ALTER` Core tables or other extensions' tables. Use sidecar tables linked by foreign key or logical ID.

## 2. Extension Contract (`manifest.json`)

Every extension requires `extensions/<slug>/manifest.json`:

```json
{
  "slug": "my-module",
  "name": "My Module",
  "version": "0.1.0",
  "license": "MIT",
  "enabled": true,
  "requires": {
    "core": ">=0.1.0",
    "php_extensions": ["pdo"],
    "extensions": [],
    "bins": []
  },
  "namespace": "WalkaboutExt\\MyModule\\",
  "src_dir": "src",
  "bootstrap": "bootstrap.php",
  "routes": "routes.php",
  "migrations_dir": "migrations",
  "cli": "cli.php"
}
```

## 3. Core APIs & EventBus Hooks

Inspect `stubs/walkabout-sdk.php` for exact method signatures on:
- `App\Core\Config` (`get`, `string`, `bool`, `section`, `storagePath`, `configPath`)
- `App\Core\Database` (`getInstance`, `query`, `transaction`, `driver`, `isSqlite`)
- `App\Core\EventBus` (`listen`, `trigger`, `apply`)
- `App\Core\ExtensionLoader` (`all`, `get`, `isLoaded`, `checkPrerequisites`)
- `App\Core\ApiToken` (`issue`, `verify`, `revoke`)

Standard Core `EventBus` hooks extensions may subscribe to:
- `nav.command_palette` (filter): add Command-K entries
- `admin.settings.tabs` (filter): register a module Settings tab
- `layout.head_tags` (filter): inject PWA manifests or meta tags
- `auth.mobile_clients` (filter): register mobile OAuth/token clients
- `user.deleted` (event): clean up extension-owned rows when a user is removed

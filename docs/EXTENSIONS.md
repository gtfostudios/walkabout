# Building Walkabout Extensions

Walkabout extensions are self-contained folders placed under `extensions/<slug>/`. They can register PSR-4 classes, routes, database migrations (SQLite and MariaDB), privileges, EventBus hooks, and dynamic `walkabout <slug>` CLI commands.

## Minimal Structure

```text
extensions/example/
  manifest.json        # Metadata, prerequisites, and entrypoints
  bootstrap.php        # EventBus listeners (loaded on boot)
  routes.php           # HTTP routes (optional)
  cli.php              # CLI handler invoked by `walkabout <slug> ...` (optional)
  migrations/          # Engine-specific *.sqlite.sql / *.mysql.sql or *.php migrations
  src/                 # PSR-4 classes matching manifest.namespace
```

See [extensions/example/manifest.json](../extensions/example/manifest.json) for a working reference, and load [stubs/walkabout-sdk.php](../stubs/walkabout-sdk.php) in your editor for full Core API type hints.

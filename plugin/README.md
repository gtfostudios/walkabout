# Walkabout AI Plugin

Standalone tooling for authoring Walkabout extensions with AI coding assistants. It needs only the `walkabout` binary on your `PATH` (and PHP 8.3+ for `php -l` syntax checks and live app introspection). No third-party wrappers, Node runtimes, or extra plugins are required.

## What Is Included

- `plugin.json`: Native Antigravity plugin manifest.
- `hooks.json`: `PostToolUse` hook that runs `walkabout hook post-edit` after `edit_file` and `write_file` (5s timeout) to catch raw HTML primitives, unsafe PHP patterns, and Core boundary violations immediately.
- `skills/walkabout-module/SKILL.md`: Compact extension authoring skill routing assistants to `walkabout sdk` (`--ai`) and `walkabout mcp`.

## Two Ways to Run It

1. **CLI + Write-Time Hook (lowest overhead):** The assistant calls `walkabout sdk blueprint|search|get|new|check --ai` directly in the shell, and `walkabout hook post-edit` checks every file edit in milliseconds.
2. **Read-Only Live MCP (`walkabout mcp`):** Starts a zero-unsafe stdio JSON-RPC 2.0 server exposing 7 read-only tools (`sdk_blueprint`, `sdk_search`, `sdk_get`, `sdk_validate`, `app_introspect`, `db_schema`, `app_last_errors`) with compact `--ai` payloads.

*(Trade-off: CLI + Hook mode keeps zero background processes running and catches mistakes right at write time, while `walkabout mcp` adds live read-only inspection of installed routes, database tables, and recent runtime errors for MCP-first editors. You can run both together.)*

---

## Editor Setup

### Antigravity

Install or register this `plugin/` directory directly (it ships `plugin.json`, `hooks.json`, and `skills/walkabout-module/SKILL.md` at the plugin root):

```bash
# Option A: copy into your workspace plugins folder
cp -r plugin .agents/plugins/walkabout

# Option B: validate before loading
agy plugin validate --strict ./plugin
```

To also enable live read-only MCP introspection in Antigravity, add `walkabout` to `.agents/mcp_config.json` (or `~/.gemini/config/mcp_config.json`):

```json
{
  "mcpServers": {
    "walkabout": {
      "command": "walkabout",
      "args": ["mcp"]
    }
  }
}
```

### Claude Code

Point Claude Code at `AGENTS.md` (loaded automatically at the repo root) and copy `skills/walkabout-module/SKILL.md` into `.claude/skills/walkabout-module/SKILL.md` if you want slash/skill discovery.

Add the read-only MCP server in `.mcp.json` at your project root:

```json
{
  "mcpServers": {
    "walkabout": {
      "command": "walkabout",
      "args": ["mcp"]
    }
  }
}
```

To enable write-time checks, add a `PostToolUse` hook in `.claude/settings.json`:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "walkabout hook post-edit",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

### Cursor

Add the read-only MCP server in `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "walkabout": {
      "command": "walkabout",
      "args": ["mcp"]
    }
  }
}
```

Cursor reads `AGENTS.md` at the repository root automatically. For the full extension workflow, copy `skills/walkabout-module/SKILL.md` into `.cursor/rules/` (or reference it in your project rules) and run `walkabout sdk check --diff --ai` from the integrated terminal after edits.

### VS Code

Add the read-only MCP server in `.vscode/mcp.json`:

```json
{
  "servers": {
    "walkabout": {
      "type": "stdio",
      "command": "walkabout",
      "args": ["mcp"]
    }
  }
}
```

Keep `AGENTS.md` at the workspace root (or reference `plugin/skills/walkabout-module/SKILL.md` from `.github/copilot-instructions.md`) and run `walkabout sdk check --diff --ai` before committing changes.

---

## Quick Verification

Confirm your `walkabout` binary and embedded SDK index work before opening your editor:

```bash
walkabout sdk blueprint settings-page --ai
walkabout sdk search "upload" --ai
walkabout sdk get Button FileStore --ai
walkabout sdk check --diff --ai
```

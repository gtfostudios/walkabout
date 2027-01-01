---
name: walkabout-module
description: >-
  Build and validate Walkabout extensions under extensions/<slug>/ via walkabout sdk or walkabout mcp.
  Trigger ONLY when authoring Walkabout modules, views, or migrations; skip for other projects.
---

# `walkabout-module`: Extension Authoring

**BLUF**: Query the embedded Walkabout SDK via `walkabout sdk <cmd> --ai` (or read-only `walkabout mcp`) before writing PHP, PHTML, or SQL. Keep all changes inside `extensions/<slug>/` and validate with `walkabout sdk check --ai`.

## 1. Lookup and Tool Routing (`IF / THEN`)

| Need | CLI Command (Default) | MCP Tool (MCP-First Clients) |
| :--- | :--- | :--- |
| Plan a new page or module stack | `walkabout sdk blueprint [archetype] --ai` | `sdk_blueprint` |
| Find UI components, Core APIs, events, tokens | `walkabout sdk search "<query>" [--kind ui\|php\|event\|token] --ai` | `sdk_search` |
| Inspect methods, defaults, rules, and examples | `walkabout sdk get <Sym1> [Sym2...] [--full] --ai` | `sdk_get` |
| Scaffold a new extension skeleton | `walkabout sdk new <slug> --preset <crud\|settings\|dashboard\|service\|cli>` | CLI only |
| Validate files, folders, Core views, or git diff | `walkabout sdk check [--core] [--diff] [--strict] [path] --ai` | `sdk_validate` |
| Inspect live routes, privileges, DB schema, or logs | `walkabout doctor` / `walkabout module list` | `app_introspect`, `db_schema`, `app_last_errors` |

## 2. 4-Step Extension Pipeline

1. **Plan**: Check the passive index in `AGENTS.md` or run `walkabout sdk blueprint <archetype> --ai` (`settings-page`, `crud-table`, `dashboard`, `modal-form`, `background-module`, `cli-extension`). **STOP** once the component and Core helper stack is confirmed.
2. **Lookup**: Batch symbol lookups in one call with `walkabout sdk get <Sym1> <Sym2> --ai` (or `sdk search` first if a name is unknown). Add `--full` only when you need every option; use `--json` for machine parsing. Do not guess component props or Core method signatures.
3. **Scaffold and Implement**: Run `walkabout sdk new <slug> --preset <preset>` for new modules, then edit only inside `extensions/<slug>/`. Let the `PostToolUse` hook (`walkabout hook post-edit`) catch `UI-*`, `PHP-*`, and `EXT-*` errors on every write.
4. **Verify**: Run `walkabout sdk check --diff --ai` (or target `extensions/<slug>`) and fix every error before finishing.

## 3. Hard Guardrails (`ALWAYS / NEVER`)

- **ALWAYS** keep routes, controllers, views, migrations, and assets inside `extensions/<slug>/` with a matching PSR-4 `namespace` in `manifest.json`.
- **ALWAYS** ship paired `migrations/*.sqlite.sql` and `migrations/*.mysql.sql` files owning only extension tables.
- **ALWAYS** render flush `ModuleHeader::render(...)` at the top of every full-page authenticated view with `'fullBleed' => true` passed to the layout; **NEVER** hand-roll a raw `<h1>` page title or raw `<input type="checkbox">` (use `SwitchControl::render()` or `Checkbox::render()`). Enforced automatically by `walkabout sdk check` (and `walkabout sdk check --core` for Core views).
- **NEVER** place status chips, badges, or pills (`Chip`, `Badge`, `StatusDot`) in `ModuleHeader` (`meta` or `actions`); reserve the top-right corner of `ModuleHeader` strictly for icons and joined icon `ButtonGroup`s (Access, Settings, etc.), and place status indicators in the page toolbar or body strip beneath `ModuleHeader`.
- **ALWAYS** use Walkabout UI components (`Button`, `Input`, `Table`, `Dialog`) and Core helpers (`Database`, `FileStore`, `CSRF`, `Validator`, `EventBus`) instead of raw HTML primitives, `new PDO(`, `move_uploaded_file`, or `session_start(`.
- **ALWAYS** attach `csp_nonce()` to any `<script>` block in `.phtml` views and avoid inline `on*=` handlers or hardcoded hex colors.
- **NEVER** modify `current/`, Core release archives, Core database tables (`ALTER TABLE` or `DROP TABLE`), or other extensions' tables.
- **NEVER** copy the component catalog into prompts or skills; query `walkabout sdk` or `walkabout mcp` on demand.
- **NEVER** bypass a static rule without a documented inline override (`ui-audit: ignore <RULE_ID>` with an 8+ character reason).

## 4. Verification

```bash
walkabout sdk check --strict --ai extensions/<slug>
```

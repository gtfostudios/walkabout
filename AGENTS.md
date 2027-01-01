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

## 4. Walkabout SDK Index (Auto-Generated)

<!-- WALKABOUT-SDK-INDEX:START -->
### Walkabout SDK Existence Map
Lookup: `walkabout sdk blueprint <arch> --ai` | `walkabout sdk search <q> --ai` | `walkabout sdk get <Name...> --ai` | `walkabout sdk check --ai`

**UI Components (App\Core\Components\*):**
- Shell: CollapsibleSidebar, ModuleHeader
- Actions: ActionBar, ActionDock, Button [<button>], ButtonGroup, CommandK, ConfirmHoldButton [confirm()], ContextMenu, CopyButton, Dropdown, Menubar, NavigationMenu, Pagination [pager], SegmentedControl, SpeedDial, Toggle
- Forms: Calendar, Checkbox [checkbox], ColorPicker, Combobox, DateField [date input], DropzoneUploader [multi-upload], Field, FileUpload [file input], Input [<input>], InputGroup, InputMask, InputOTP, Label [<label>], MarkdownEditor, MultiRangeSlider, NativeSelect [<select>], NumberField [number input], RadioGroup [radio], SearchField [search input], Select [rich <select>], Slider, SwitchControl [toggle], TagInput, Textarea [<textarea>], TimeField [time input], TransferList
- Tables: DataTable [sortable <table>], FileExplorer [file grid], Table [<table>]
- Overlays: Dialog [<dialog>], Drawer [slide-over], HoverCard, Popconfirm [confirm()], Popover, Tooltip [title=]
- Navigation: Accordion, Breadcrumbs, Collapsible, Scrollspy, Stepper, Tabs [JS tabs]
- Workspace: SplitPane, TreeView
- Metrics: Chart, Stat
- Feedback: Alert [banner], FeedbackIcon, Loader, LoadingOverlay, OverlayBlocker, Progress, ProgressRing, ReadingProgress, Skeleton, Spinner, StatusDot, Toast
- Display: Avatar, AvatarGroup, Badge [badge], Blockquote, Card [panel], Chip [pill], CodeBlock, ColorSwatch, ComponentDemo, ConnectionCard, DescriptionList, EmptyState, Figure, Flag, Gradient, Icon [<svg>], IdentityBadges, InfoHint, InterestChips, IntroDisclosure, Item, KanbanBoard, Kbd, MarkdownPreview, Meter, Poll, ProjectCard, Prose, Rating, ReactionBar, SegmentedCapacityBar, SettingGroup, SparklineTile, Spoiler, SpotlightCard, StatusTicker, TagGroup, TeaserMask, Timeline, Timer
- Layout: AspectRatio, BentoGrid, Container, Grid, Group, Resizable, ScrollArea, ScrollFadeRail, ScrollShadow, Separator, Sidebar, Stack, SurfacePattern
- Lists: ListGroup [<ul> rows]
- Media: AsyncImage, AudioPlayer, Carousel, ComparisonSlider, ImageCropper, InfiniteScroll, Lightbox, MediaModal [media modal], Sortable, VideoPlayer, YouTubeEmbed
- Internal: ComponentGuard, FluentBuilderTrait

**Core PHP (App\Core\*):**
- Data/Storage: Database [new PDO], MigrationRunner [manual SQL], FileStore [move_uploaded_file/ZipArchive], Cache [apcu_*], CompiledPhpCache, Setting [INI/JSON], Paginator
- Auth/Security: Auth [session_start/roles], CSRF [raw csrf_token], Crypto [openssl/hmac], ApiToken, GoogleOAuth, Html [parse_url], HtmlSanitizer [strip_tags], Validator [filter_var], Onboarding
- HTTP/Routing/Views: Router, Route, Request, Controller, View [raw include], HttpResponse [raw JSON header], HttpConditional [ETag/304], ErrorPage, Json [json_encode], Logger [error_log], Theme, UserAgent
- Modules/Time/Format: EventBus, ExtensionLoader, ModuleRegistry, Scheduler [host cron], DateTimeHelper [date()], Format [number_format], Alert::flash [$_SESSION flash], Autoloader
- Global Helpers: e() [htmlspecialchars], csp_nonce() [<script> nonce], csrf_field(), csrf_token(), request_id(), __(), format_human_date(), format_date(), format_bytes(), format_duration()

**EventBus Hooks:** admin.settings.tabs, admin.settings.updated, auth.google.locked, auth.login.succeeded, auth.logout, auth.mobile_clients, db.query:slow, layout.brand, layout.head_tags, module.access.changed, module.removing, nav.command_palette, nav.profile_menu, nav.sidebar_tree, scheduler.tasks, setup.completed, user.deleted
**Tokens:** tokens.surfaces [hex bg], tokens.text [hex text], tokens.borders [hex border], tokens.status [raw red/green], tokens.expressive
**Blueprints:** settings-page, crud-table, dashboard, modal-form, background-module, cli-extension
<!-- WALKABOUT-SDK-INDEX:END -->

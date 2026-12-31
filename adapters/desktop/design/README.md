# SatBraid Desktop — UI/UX design system (specification, not yet implemented)

**Status: this is a specification, not a built UI.** No Tauri app, no windows, no components exist
in this repo yet — `adapters/desktop` today is only the capability-lease policy engine and an
authenticated IPC transport skeleton (see `../src/lib.rs`'s module docs and `../README.md`). This
directory exists so the first real UI implementation has a settled visual/interaction spec to build
against, rather than re-deriving one from scratch or from prose scattered across sessions.

This document does **not** revisit the desktop architecture, backend, agent system, marketplace
protocol, security model, or capability engine — those are unchanged (see `../README.md` and the
plan file referenced from `HANDOFF.md`'s 2026-09-08 `adapters/desktop` entry). This is UI/UX only.

## Core philosophy

**Familiar interaction patterns + a distinct SatBraid visual identity.** Basic desktop behavior
(sidebars, tabs, resizable panels, context menus, command palette) should feel exactly like modern
tools users already know (ChatGPT, Claude Code, Cursor, VS Code). Differentiation comes from the
**visual language** (the forest palette, §"Color system" below) and from SatBraid's actual
functionality — never from inventing unfamiliar basic interaction mechanics.

Emotional target: **calm, focused, mature, trustworthy, comfortable for hours of use** — "quiet
control room," not "hacker terminal" and not "financial exchange." Explicitly avoid: neon/matrix
green, cyberpunk/crypto-trading aesthetics, gamification, glowing/pulsing "AI" indicators.

## Color system

Defined as CSS custom properties in [`tokens.css`](tokens.css) — **every component references a
semantic token (`var(--surface-panel)`, `var(--semantic-economic)`, ...), never a raw hex value.**
This is what makes the two themes predictable and keeps them from drifting apart.

- **Forest Mist (light)** — warm, green-tinted neutrals, not cold pure white. Background `#F3F6F1`,
  primary accent `#39734D`.
- **Deep Forest (dark)** — not pure black. Background `#101713`, primary accent `#5FA875`.
- **Green-family hierarchy**, not one global green: `--green-forest` (navigation/structural),
  `--green-moss` (normal active elements), `--green-fern` (agent/runtime activity), `--green-sage`
  (passive informational), `--green-pine` (security/policy surfaces).
- **Distinct semantic families beyond green** — because the base identity is already green, "success"
  is never the only thing shown in green: `--semantic-local` (fern), `--semantic-cloud` (muted
  blue), `--semantic-marketplace` (muted violet), `--semantic-economic` (warm amber/gold —
  Bitcoin/payment values are **never** shown in green, specifically so "an agent is running" and
  "money moved" are never visually confusable), `--semantic-warning` (amber), `--semantic-danger`
  (muted red).
- **Never color alone.** Every status pairs color with an icon, a text label, or both.

## Layout philosophy

Configurable regions, not one fixed maximal layout:

- **Left sidebar** — open/closed/compact-icon, manually resizable, remembers width and state.
  Surfaces daily-workflow items more prominently than rarely used configuration.
- **Main working surface** — the visual center of gravity.
- **Right Inspector** (optional) — context-specific secondary information for the active tab, not
  a separate dashboard. Resizable, remembers width and last-selected section per context.
- **Bottom panel** (optional) — terminal/logs/timeline/tests/problems/output/tool activity,
  IDE-style: hide/show, vertical resize, restore previous size, optional temporary maximize.

Three density presets, not one forced layout: **Focused** (main area only), **Normal** (+ sidebar),
**Power-user** (+ Inspector + bottom panel).

Dividers are visually quiet until hovered — no strong permanent split-bar chrome. All panel sizes,
visibility, open tabs, tab order, pinned tabs, and theme choice persist per workspace, so reopening
the app feels like returning to the same workspace.

## Tabs

Full desktop tab semantics where technically practical: reorder, close (incl. middle-click), pin,
close-others, close-to-right, reopen-recently-closed, drag to reposition, detach into a window if
the shell supports it. Concise titles (`Contract #281`, `Relay Health`, `Codex · UI`), one small
state indicator per tab (`running` / `waiting` / `finished` / `attention` / `error`) — no badge
clutter.

## Components — key rules

- **Shape**: small controls ≈6px radius, panels/cards ≈8–10px, dialogs ≈10–12px (`--radius-control`,
  `--radius-panel`, `--radius-dialog` in `tokens.css`). No 20–30px pill-everywhere styling.
- **Depth**: prefer surface-level differences (`background → panel → elevated`) over heavy shadows,
  especially in dark mode. Light mode: soft border + very subtle shadow, not floating-card shadows.
- **Typography**: UI text in Inter/Geist/IBM Plex Sans; IDs/hashes/technical values in a monospace
  face (Geist Mono/JetBrains Mono/IBM Plex Mono) — see `--font-ui`/`--font-mono`. Tabular numerals
  for aligned technical values (tokens, cost, latency, sats).
- **Icons**: one coherent outline family; never mix filled icons, emoji, and illustrations. Pair
  icon + text for anything status-critical.
- **Status chips**: small icon + subtle tinted background + short label — never large bright pills.
- **Buttons**: one clear primary action per local context (solid forest green); secondary = neutral
  or subtle green surface; tertiary = text/ghost; destructive = muted red, reserved for genuinely
  destructive actions.
- **Selection**: tinted surface (`--surface-selected`), not a filled accent-color row.
- **Hover/focus**: hover = slight surface/border/text shift, never dramatic movement. Focus = a
  clear, restrained ring (`--accent-focus-ring`) in both themes — never removed without a better
  replacement.
- **Progressive disclosure** (the single most important rule): show a plain-language summary first,
  full technical detail on demand — `Run cost €0.18` before a token breakdown, `Project only ·
  Internet restricted` before the full capability-lease scope, `Balanced` before the full routing
  policy. This is the direct UI expression of the capability model in `../src/capability.rs`: a
  lease's full `ResourceKind`/scope/TTL is real and inspectable, but the default view is a
  human sentence, not the struct.
- **Security posture is ambient, not alarming**: a concise, always-visible indicator (e.g. `PRIVATE
  PC · RESTRICTED`) styled in the sage/forest family; only an actual boundary crossing (broad
  machine access, signer access, wallet action, destructive action) escalates toward amber. Routine
  agent activity stays visually calm — this mirrors the architecture's own R-7 discipline (a
  timeout is never displayed as if it were proof of something) applied to visual tone, not just
  wording.

## Interaction references

Borrow interaction conventions, never visual branding, from ChatGPT, Claude Code, Cursor, and VS
Code: collapsible sidebars, command palette (`Ctrl+K`), tab behavior (`Ctrl+Tab` / `Ctrl+Shift+Tab`
/ `Ctrl+W`), resizable/dockable panels, independent per-panel scrolling, an unobtrusive "jump to
latest" control instead of forcibly pinning scroll during streaming output.

## Anti-patterns (explicitly reject these)

Giant KPI-card dashboards; neon-green-on-black; glowing/pulsing agent indicators; oversized pill
shapes and 20–30px card radii; hidden hover-only navigation; permanently visible advanced controls
crowding the composer; treating every tool call as a giant chat card; red warnings for routine
operation; visually treating every running agent as an emergency; crypto-exchange/price-ticker
styling anywhere, including the marketplace screens.

## Using this spec

1. Import [`tokens.css`](tokens.css) (or port its variable set to whatever the chosen UI framework's
   theming mechanism is — Tauri's webview can consume CSS custom properties directly) before
   building any component.
2. Every new component references tokens, never literal colors.
3. `[data-theme="dark"]` is the explicit user override; the `prefers-color-scheme: dark` block is
   the system default — keep both in sync, per `tokens.css`'s own comment.
4. This spec does not choose a UI framework — see `HANDOFF.md`'s note that the Tauri
   recommendation and its Node-at-build-time question are still `[UNRESOLVED]`, pending an ADR.

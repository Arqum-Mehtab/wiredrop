# WireDrop Design System (`DESIGN.md`)

WireDrop pairs **Spotify Desktop**'s matte obsidian spatial shell with **Apple AirDrop**'s calm, zero-friction direct drop interaction.

---

## 1. Layout & Spatial Shell

* **Viewport:** Fixed `100vh` desktop-app frame (`overflow: hidden` on `body`); only the active main stage scrolls independently.
* **3-Zone Grid (`padding: 8px`, `gap: 8px` on `#000000` canvas):**
  1. **Left Navigation Sidebar:** `232px` fixed width, `#121212`, `border-radius: 10px`, borderless, `padding: 16px 12px`.
  2. **Main Stage:** `1fr` flexible center area, `#121212`, `border-radius: 10px`, borderless, internal scroll container.
  3. **Pinned Bottom Dock:** Full-width `64px` fixed bar, `#121212`, `border-radius: 10px`, borderless.

---

## 2. 4px / 8px Spacing Grid

Every padding, gap, and margin is strictly drawn from the base scale:

* `4px`, `8px`, `12px`, `16px`, `20px`, `24px`, `32px`.

---

## 3. Surface Elevation & Color Tokens

Separation relies on matte tonal contrast and `8px` canvas gaps — **not** gray `1px` outer panel borders.

| Token | Value | Role |
|---|---|---|
| `--bg-canvas` | `#000000` | Outer frame & panel gaps |
| `--bg-panel` | `#121212` | Sidebar, Main Stage, Bottom Dock (`10px` radius, borderless) |
| `--bg-surface` | `#181818` | Grouped settings blocks, track rows, inputs, peer circle fill |
| `--bg-hover` | `#242424` | Interactive hover elevation & secondary pill buttons |
| `--bg-active` | `#2A2A2A` | Active nav pill / pressed surface |
| `--divider` | `rgba(255, 255, 255, 0.06)` | Internal hairlines between Settings rows and modal sections only |
| `--shadow-modal` | `0 20px 50px rgba(0, 0, 0, 0.65)` | Floating modals & popovers only |
| `--accent` | `#1DB954` | Primary CTA, selected peer ring, active progress fill, ready dot |
| `--accent-hover` | `#1ED760` | Primary CTA hover |
| `--text-primary` | `#FFFFFF` | Active headings, primary values |
| `--text-secondary` | `#A7A7A7` | Subtitles, secondary labels, nav inactive |
| `--text-muted` | `#6A6A6A` | Captions, placeholders, subtle metadata |
| `--status-warn` | `#F59E0B` | Wi-Fi / 100 Mbps cap / paused / reconnecting indicators |
| `--status-error` | `#EF4444` | Errors, low disk space banner, failed dot |

---

## 4. Bundled Offline Typography (OFL-1.1)

Fonts are embedded directly inside `wiredrop.exe` and served locally over HTTP (`font/woff2`):

* **UI Sans:** `"Figtree"` (`/assets/figtree.woff2`), weights `400..600`, fallback `-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`.
* **Monospace Telemetry:** `"JetBrains Mono"` (`/assets/jetbrains-mono.woff2`), weights `400..600`, fallback `Consolas, monospace`.

### Type Scale
* **Stage Title:** `20px` / `600` / `line-height: 1.2` / `letter-spacing: -0.02em`
* **Section Eyebrow:** `11px` / `600` / `uppercase` / `letter-spacing: 0.06em` / `#727272`
* **Body / Nav / Row Titles:** `13.5px` / `500` (nav, buttons, row titles) or `400` (descriptions) / `line-height: 1.4`
* **Subtitles / Metadata:** `12px` / `400` / `#A7A7A7`
* **Telemetry & Technical Identifiers:** `--font-mono`, `12px`, `font-variant-numeric: tabular-nums` (`MB/s`, `GB`, `ETA`, IPv4, `#code`, paths)

---

## 5. Strict Anti-"AI Slop" Guardrails

1. **Zero `font-weight: 700`** anywhere in stylesheets. Maximum weight is `600` (stage headings, eyebrows, peer hostnames).
2. **Zero neon glows**, colored `box-shadow` halos, or green-tinted card backgrounds.
3. **Zero `linear-gradient`** surfaces on panels, cards, or buttons.
4. **Zero `0.00 / 0.00 GB` idle telemetry** or empty progress bars when idle.
5. **Zero SSE DOM jitter:** UI lists diff stable keys (`lastPeersSig`, `lastQueueSig`, `lastRecentSig`, `lastClipsSig`, `lastSharesSig`, `lastIfacesSig`) before re-rendering; live progress numbers and sparkline coordinates mutate in-place by element ID.

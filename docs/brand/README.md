# squall — visual identity · **The Gust**

A storm in a single binary, wearing the **giuskywalkerxyz** system (near-black canvas, red blade,
green code, teal HUD, JetBrains Mono + Inter, the `root@giuskywalker:~#` prompt) with a squall-only
concept: **the gust** — wind-blown code, a giant wind-ribbon S, skewed motion type, vector chips and
gust streaks. No tilted HUD polygon, no scanlines, no echo rings: those belong to other tools.

![squall brand sheet](squall-brand-sheet.png)

Shared tokens with [github.com/giuskywalkerxyz](https://github.com/giuskywalkerxyz) and
[giullianoamaral.com](https://giullianoamaral.com); the composition is squall's own.

## The concept — the gust

| Motif | What it is |
|---|---|
| **Wind-ribbon S** | The mark: a slanted S drawn as one ribbon — blade-red for the force in, terminal-green streaks entering top-left and teal HUD streaks leaving bottom-right. On banners it appears tileless, large and tilted `-9°`, cutting across the right side. |
| **Gust streaks** | Rounded ribbons in green, teal and red that sweep across the canvas and sit behind/around the ribbon. They are also squall's own rule (`gust.svg`): three stacked streaks. |
| **Wind-blown code** | Green matrix code blown sideways (rain rotated `-18°`) — motion instead of falling columns. |
| **Skewed motion type** | Title and wordmark are skewed `-8° / -7°` (JetBrains Mono ExtraBold) to lean into the wind. |
| **Vector chips** | One pill per vector, each owning a palette accent: `http3` HUD teal, `http2` blade red, `http1` terminal green, `mixed` magenta, `syn` orange, `udp` acid. |

## The mark

A slanted **S** drawn as a single wind ribbon inside a near-black rounded tile. Three streaks enter
top-left in terminal green and leave bottom-right in teal HUD.

| File | Use |
|---|---|
| `squall-mark.svg` / `squall-mark-1024.png` | master mark (vector + 1024 px raster) |
| `squall-mark-512.png` · `-256` · `-128` · `-64` · `-32` | raster sizes for apps, docs and avatars |
| `squall-favicon.ico` | 16 / 24 / 32 / 48 / 64 px favicon |
| `squall-mark-mono-white.svg` / `.png` | one-colour mark for dark or busy backgrounds |
| `squall-mark-mono-ink.svg` / `.png` | one-colour mark for paper / light backgrounds |
| `gust.svg` | squall's own divider — three gust streaks |
| `saber.svg` | the owner's red-blade divider (profile signature, used under the README hero) |

## Lockups, banner and cards

| File | Use |
|---|---|
| `squall-logo-dark.svg` / `.png` | primary lockup on the near-black canvas (`1600×560`) |
| `squall-logo-light.svg` / `.png` | lockup on paper `#edf3f0` (`1600×560`) |
| `squall-wordmark-dark.svg` / `.png` | wordmark only, for dark backgrounds |
| `squall-wordmark-light.svg` / `.png` | wordmark only, for paper / light backgrounds |
| `squall-banner.svg` / `.png` | README banner (`1280×400`): prompt → skewed title → red subtitle → prompt → vector chips, hero ribbon on the right |
| `squall-social-card.svg` / `.png` | social / Open Graph card (`1280×640`) |
| `squall-brand-sheet.svg` / `.png` | one-page overview (`1600×1340`) with the vector palette |

The banner is dark-native (one file for both GitHub themes) and 1280×400 like the owner's profile
banner, but its layout is squall's own: no diagonal blade, no tilted HUD panel, no scanlines.

## Colour

| Token | Hex | Role |
|---|---|---|
| Canvas | `#05090b` | primary background (site `--bg` is `#06090b`) |
| Surface | `#0b1113` | raised panels, chips, brand-sheet cards (`--bg-2` `#0e1517`) |
| Ink | `#edf3f0` | primary text on dark (`#f4f7f5` headline white) |
| Ink 2 / Muted | `#aab8b3` / `#7b8b86` | secondary text, captions |
| Line | `#182220` / `#24322f` | hairlines and borders |
| Blade | `#ff4a5f` | primary accent — ribbon, subtitle, tagline, `http2` |
| Blade hot / soft | `#ff1f3d` / `#ff6e7f` | ribbon start / secondary red |
| Blade core | `#fff3f5` | white-hot centre |
| Term | `#3ddc84` | terminal green — prompt, success, incoming gust, `http1` |
| HUD | `#8ff5df` | teal HUD — links, outgoing gust, `http3` |
| Accents | `#ff2bd6` magenta (`mixed`) · `#ff9254` orange (`syn`) · `#e8f24a` acid (`udp`) | vector-only accents from the owner palette |

The signature **gust gradient** runs `#ff1f3d → #ff4a5f → #ff9254` on the ribbon, and
`#3ddc84 → #8ff5df → #ff4a5f` on the gust streaks.

## Typography

- **JetBrains Mono** — Regular / Medium / Bold / ExtraBold for the wordmark, headings, prompts,
  terminal output, flags and data.
- **Inter** — Regular / Medium / SemiBold / Bold for body copy, captions and UI.

Both are open-source fonts (SIL OFL). The SVGs declare them by name; the PNG exports are rendered with
them so they look the same everywhere.

## Usage rules

- Keep clear space of at least one ribbon-width around the mark.
- Use the blade ribbon on Canvas; use the one-colour marks when contrast or reproduction is limited.
- Wordmark: Ink on dark, Canvas on paper. Never stretch, rotate, outline or recolour the mark.
- Minimum icon size: 24 px (use `squall-mark-32.png` or larger for favicons).
- Tagline: **Modern multi-vector DoS stress tester**; the name is always lowercase: `squall`.
- Prompt motif: `root@giuskywalker:~#` in Term green, command in Ink soft, block cursor.
- Squall's unique motifs (gust streaks, wind-blown code, skewed motion type, vector chips) are
  squall-only — do not reuse them for another tool.

All files are generated from the SVG sources in this directory and ship under the repository's MIT
license. Generator sources: `Agents/…/brand/` (imports the shared identity module
`Shared/offsec-tools/brand/sith.py`).

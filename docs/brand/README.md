# squall — visual identity

A storm in a single binary — wearing the **giuskywalkerxyz** identity: near-black canvas, red blade,
falling green code, teal HUD.

![squall brand sheet](squall-brand-sheet.png)

The identity is shared with [github.com/giuskywalkerxyz](https://github.com/giuskywalkerxyz) and
[giullianoamaral.com](https://giullianoamaral.com): every OffSecForge tool uses the same canvas, palette,
type, prompt and blade motifs, with its own mark in the same system.

## The mark

A slanted **S** drawn as a single wind ribbon — the gust — inside a near-black rounded tile. The ribbon
is blade-red (force in); three streaks enter top-left in terminal green and leave bottom-right in teal
HUD (force out).

| File | Use |
|---|---|
| `squall-mark.svg` / `squall-mark-1024.png` | master mark (vector + 1024 px raster) |
| `squall-mark-512.png` · `-256` · `-128` · `-64` · `-32` | raster sizes for apps, docs and avatars |
| `squall-favicon.ico` | 16 / 24 / 32 / 48 / 64 px favicon |
| `squall-mark-mono-white.svg` / `.png` | one-colour mark for dark or busy backgrounds |
| `squall-mark-mono-ink.svg` / `.png` | one-colour mark for paper / light backgrounds |
| `saber.svg` | the red-blade section divider from the profile README |

## Lockups and banners

| File | Use |
|---|---|
| `squall-logo-dark.svg` / `.png` | primary lockup on the near-black canvas (`1600×560`) |
| `squall-logo-light.svg` / `.png` | lockup on paper `#edf3f0` (`1600×560`) |
| `squall-wordmark-dark.svg` / `.png` | wordmark only, for dark backgrounds |
| `squall-wordmark-light.svg` / `.png` | wordmark only, for paper / light backgrounds |
| `squall-banner.svg` / `.png` | README banner (`1280×400`, profile anatomy) |
| `squall-social-card.svg` / `.png` | social / Open Graph card (`1280×640`) |
| `squall-brand-sheet.svg` / `.png` | one-page overview of the whole identity (`1600×1340`) |

The README banner follows the profile banner's anatomy: near-black canvas with a red radial glow,
falling green code, a diagonal red blade, glitch bars, a tilted teal HUD readout, the
`root@giuskywalker:~#` prompt, the tool name in JetBrains Mono ExtraBold, a red subtitle and a blinking
cursor. Like the profile, it is dark-native, so one banner serves both GitHub themes.

## Colour

| Token | Hex | Role |
|---|---|---|
| Canvas | `#05090b` | primary background (profile banner; site `--bg` is `#06090b`) |
| Surface | `#0b1113` | raised panels, brand-sheet cards (`--bg-2` `#0e1517`) |
| Ink | `#edf3f0` | primary text on dark |
| Ink soft | `#f4f7f5` | headline white |
| Ink 2 / Muted | `#aab8b3` / `#7b8b86` | secondary text, captions |
| Line | `#182220` / `#24322f` | hairlines and borders |
| Blade | `#ff4a5f` | primary accent — red blade, subtitle, tagline |
| Blade hot | `#ff1f3d` | blade glow, ribbon start |
| Blade soft | `#ff6e7f` | secondary red accent |
| Blade core | `#fff3f5` | white-hot blade centre |
| Term | `#3ddc84` | terminal green — prompt, success, incoming gust |
| HUD | `#8ff5df` | teal HUD — readouts, links, outgoing gust |
| HUD 2 | `#2de2c6` | secondary teal |
| Acid / Magenta | `#e8f24a` / `#ff2bd6` | glitch bars only |

The signature **blade gradient** runs `#ff1f3d → #ff4a5f → #ff9254` (ribbon, rules, cursor glow).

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

All files are generated from the SVG sources in this directory and ship under the repository's MIT
license. Generator sources: `Agents/…/brand/` (imports the shared identity module
`Shared/offsec-tools/brand/sith.py`).

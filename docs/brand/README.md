# squall — visual identity

A storm in a single binary. The identity is built around one idea: **the gust**.

![squall brand sheet](squall-brand-sheet.png)

## The mark

A slanted **S** drawn as a single wind ribbon — cyan where the gust hits, violet at the tail — inside a
deep-ink rounded tile. Three streaks enter top-left and leave bottom-right: force in, force out.

| File | Use |
|---|---|
| `squall-mark.svg` / `squall-mark-1024.png` | master mark (vector + 1024 px raster) |
| `squall-mark-512.png` · `-256` · `-128` · `-64` · `-32` | raster sizes for apps, docs and avatars |
| `squall-favicon.ico` | 16 / 24 / 32 / 48 / 64 px favicon |
| `squall-mark-mono-white.svg` / `.png` | one-colour mark for dark or busy backgrounds |
| `squall-mark-mono-ink.svg` / `.png` | one-colour mark for light backgrounds |

## Lockups

| File | Use |
|---|---|
| `squall-logo-dark.svg` / `.png` | primary lockup on Ink (`1600×560`) |
| `squall-logo-light.svg` / `.png` | primary lockup on Mist (`1600×560`) |
| `squall-wordmark-dark.svg` / `.png` | wordmark only, for dark backgrounds |
| `squall-wordmark-light.svg` / `.png` | wordmark only, for light backgrounds |
| `squall-banner-dark.svg` / `.png` | README / docs banner on dark (`1600×480`) |
| `squall-banner-light.svg` / `.png` | README / docs banner on light (`1600×480`) |
| `squall-social-card.svg` / `.png` | social / Open Graph card (`1280×640`) |
| `squall-brand-sheet.svg` / `.png` | one-page overview of the whole identity (`1600×1360`) |

The README banner uses `<picture>` with `prefers-color-scheme`, so GitHub picks the dark or light banner
to match the reader's theme.

## Colour

| Name | Hex | Role |
|---|---|---|
| Ink | `#0A101A` | primary dark background |
| Navy | `#101B2E` | raised dark surfaces |
| Mist | `#F4F8FC` | primary light background |
| White | `#F0F6FC` | wordmark / primary text on dark |
| Cyan | `#56D4DD` | gust gradient start · HTTP/1.1 · healthy |
| Blue | `#6FB6FF` | gust gradient middle · HTTP/2 |
| Violet | `#BC8CFF` | gust gradient end · HTTP/3 |
| Pink | `#F778BA` | mixed vector accent |
| Amber | `#E3B341` | warnings · SYN vector |
| Mint | `#56D364` | success · UDP vector |

The signature **gust gradient** runs `#56D4DD → #6FB6FF → #BC8CFF` (mark ribbon, rules, accents).

## Typography

- **Avenir Next** — Heavy / Bold for the wordmark and headings, Demi Bold / Medium for UI and body.
- **Menlo** — Regular / Bold for terminal output, flags, identifiers and data.

## Usage rules

- Keep clear space of at least one ribbon-width around the mark.
- Use the gradient mark on Ink or Mist; use the one-colour marks when contrast or reproduction is limited.
- Wordmark: white on dark, Ink on light. Never stretch, rotate, outline or recolour the mark.
- Minimum icon size: 24 px (use `squall-mark-32.png` or larger for favicons).
- The tagline is **Modern multi-vector DoS stress tester**; the name is always lowercase: `squall`.

All files are generated from the SVG sources in this directory (fonts: Avenir Next and Menlo, both
present on macOS) and ship under the repository's MIT license.

# SOC Platform Design System

**Version**: 2.0 — Linear × Sentry  
**Date**: 2026-06-17  
**Designer**: KJ Coding

---

## Design Philosophy

深色优先设计，专为 24/7 SOC 监控场景优化。

- **Linear** — 背景层级和头发线边框的精细度
- **Sentry** — 5 级严重性语义色体系

## Core Tokens

### Backgrounds

| Token | Value | Usage |
|-------|-------|-------|
| `--bg-base` | `#0a0a0f` | Page background (near-black) |
| `--bg-surface` | `#111119` | Sidebar, header |
| `--bg-elevated` | `#1a1a24` | Cards, dialogs |
| `--bg-overlay` | `#222230` | Inputs, select dropdowns |
| `--bg-hover` | `rgba(99,102,241,0.06)` | Row/item hover |
| `--bg-active` | `rgba(99,102,241,0.10)` | Active/selected state |

### Primary — Lavender Indigo

| Token | Value | Usage |
|-------|-------|-------|
| `--color-primary` | `#6366f1` | Buttons, links, active state |
| `--color-primary-hover` | `#818cf8` | Hover state |
| `--color-primary-dim` | `rgba(99,102,241,0.15)` | Backgrounds, badges |

### 5-Level Severity (Sentry-inspired)

| Level | Color | Token | Dim Token |
|-------|-------|-------|-----------|
| Critical | 🔴 `#ef4444` | `--color-critical` | `--color-critical-dim` |
| High | 🟠 `#f97316` | `--color-high` | `--color-high-dim` |
| Medium | 🟡 `#eab308` | `--color-medium` | `--color-medium-dim` |
| Low | 🟢 `#22c55e` | `--color-low` | `--color-low-dim` |
| Info | 🔵 `#6366f1` | `--color-info` | `--color-info-dim` |

### Borders

| Token | Value | Usage |
|-------|-------|-------|
| `--border-default` | `rgba(255,255,255,0.08)` | Hairline borders |
| `--border-subtle` | `rgba(255,255,255,0.05)` | Very subtle dividers |
| `--border-hover` | `rgba(99,102,241,0.25)` | Hover/focus borders |

### Text

| Token | Value | Usage |
|-------|-------|-------|
| `--text-primary` | `#ededef` | Headings, body text |
| `--text-secondary` | `#8b8b98` | Labels, descriptions |
| `--text-muted` | `#5c5c66` | Placeholders, disabled |
| `--text-accent` | `#a5a6f6` | Links, highlights |

## Component Patterns

### Sidebar
- Lavender gradient accent line at top (`::before` pseudo-element)
- Active menu item: left border + gradient background fade

### Header
- Bottom gradient line (`::after` pseudo-element, 0.3 opacity)

### Login
- Near-black background (`#0a0a0f`)
- Glass card with blur + lavender glow shadow
- Grid pattern overlay at 3% opacity

### Cards
- `--bg-elevated` background
- Hairline border (`--border-default`)
- Hover: lavender glow + border highlight

### Charts
- Pie/Risk charts use 5-level severity palette
- Background matches `--bg-base`

## Migration Notes

v1 (Deep Ocean Blue) → v2 (Linear × Sentry):
- `--color-primary`: `#38bdf8` (cyan) → `#6366f1` (lavender indigo)
- `--bg-base`: `#0b1120` (dark blue) → `#0a0a0f` (near-black)
- New: 5-level severity tokens (`--color-critical/high/medium/low/info`)
- New: severity CSS classes (`.severity-critical`, `.severity-high-bg`, etc.)

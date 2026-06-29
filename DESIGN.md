---
version: 1.0.0
name: SOC Platform Design System
description: "Security Operations Center dark UI — inspired by Linear's near-black surfaces & Sentry's structured severity palette. Precision-crafted for 24/7 monitoring environments."
---

# SOC Platform Design System

## Philosophy

Designed for operators who stare at screens for hours. Dark-first, high-contrast, zero decorative noise. Every pixel serves information density or visual hierarchy.

**References:** Linear (surface hierarchy, typography precision), Sentry (severity semantics, structured data presentation).

---

## Colors

### Surface Hierarchy (Linear-inspired)

| Token | Value | Usage |
|-------|-------|-------|
| `--bg-base` | `#0a0a0f` | Page background, deepest layer |
| `--bg-surface` | `#111116` | Sidebar, card interiors |
| `--bg-elevated` | `#1a1a22` | Cards, panels, dropdowns |
| `--bg-overlay` | `#222230` | Table headers, hover states |
| `--bg-hover` | `rgba(99, 130, 255, 0.06)` | Interactive hover on surfaces |
| `--bg-active` | `rgba(99, 130, 255, 0.12)` | Active/selected state |

### Accent (Linear lavender-blue)

| Token | Value | Usage |
|-------|-------|-------|
| `--color-primary` | `#6366f1` | Primary actions, links, active states |
| `--color-primary-hover` | `#818cf8` | Hover state |
| `--color-primary-dim` | `rgba(99, 102, 241, 0.15)` | Backgrounds, tags, badges |

### Semantic Severity (Sentry-inspired)

| Token | Value | Usage |
|-------|-------|-------|
| `--color-critical` | `#f43f5e` | Critical severity, P0 |
| `--color-high` | `#f97316` | High severity, P1 |
| `--color-medium` | `#eab308` | Medium severity, P2 |
| `--color-low` | `#22c55e` | Low severity, P3 |
| `--color-info` | `#6366f1` | Informational |
| `--color-success` | `#22c55e` | Success states |
| `--color-warning` | `#f97316` | Warning states |
| `--color-danger` | `#f43f5e` | Error/danger states |

### Text Hierarchy (Linear precision)

| Token | Value | Usage |
|-------|-------|-------|
| `--text-primary` | `#eeeef0` | Headings, primary content |
| `--text-secondary` | `#8b8b9e` | Body text, descriptions |
| `--text-muted` | `#5c5c6f` | Placeholders, disabled text |
| `--text-accent` | `#a5b4fc` | Links, accent text |

### Borders (Hairline system)

| Token | Value | Usage |
|-------|-------|-------|
| `--border-default` | `rgba(255, 255, 255, 0.08)` | Default card borders |
| `--border-subtle` | `rgba(255, 255, 255, 0.04)` | Dividers, separators |
| `--border-hover` | `rgba(99, 130, 255, 0.3)` | Hover/focus borders |

### Shadows

| Token | Value |
|-------|-------|
| `--shadow-sm` | `0 1px 2px rgba(0, 0, 0, 0.4)` |
| `--shadow-md` | `0 4px 12px rgba(0, 0, 0, 0.5)` |
| `--shadow-lg` | `0 8px 24px rgba(0, 0, 0, 0.6)` |
| `--shadow-glow` | `0 0 20px rgba(99, 102, 241, 0.08)` |

---

## Typography

| Role | Font | Size | Weight | Line-height |
|------|------|------|--------|-------------|
| Display | Inter | 28px | 600 | 1.3 |
| H2 / Section | Inter | 20px | 600 | 1.4 |
| H3 / Card Title | Inter | 16px | 600 | 1.5 |
| Body | Inter | 14px | 400 | 1.6 |
| Caption | Inter | 12px | 400 | 1.5 |
| Mono | JetBrains Mono | 13px | 400 | 1.5 |
| Button | Inter | 14px | 500 | 1.0 |

**Font Stack:** `'Inter', -apple-system, 'PingFang SC', 'Microsoft YaHei', sans-serif`

---

## Spacing

4px base grid: 4, 8, 12, 16, 20, 24, 32, 40, 48, 64

---

## Border Radius

| Token | Value |
|-------|-------|
| `--radius-sm` | `6px` |
| `--radius-md` | `8px` |
| `--radius-lg` | `12px` |
| `--radius-xl` | `16px` |

---

## Component Specifications

### Sidebar
- Width: 240px (collapsed: 64px)
- Background: `--bg-surface`
- Active item: gradient `rgba(99, 102, 241, 0.2)` with left accent bar
- Text: `--text-secondary`, active: `--text-primary`

### Header
- Height: 56px
- Background: `--bg-surface`
- Bottom border: `--border-default`
- Search trigger: `--bg-elevated` background, `--border-default` border

### Cards
- Background: `--bg-elevated`
- Border: `--border-default`
- Radius: `--radius-lg`
- Hover: border → `--border-hover`, shadow → `--shadow-glow`

### Tables
- Header: `--bg-overlay`
- Row hover: `--bg-hover`
- Border: `--border-subtle`
- Text: `--text-primary` (cells), `--text-secondary` (headers)

### Buttons
- Primary: `--color-primary` bg, white text, `--radius-md`
- Ghost: transparent bg, `--text-secondary` text, border on hover
- Size: height 32px, padding 0 16px, font 14px/500

### Tags/Badges
- Severity: colored text + dim background
- Status: `--color-primary-dim` style

---

## Transitions

| Token | Value |
|-------|-------|
| `--transition-fast` | `150ms ease` |
| `--transition-normal` | `250ms ease` |

---

## Animation

- Page transitions: fade + translateY(8px), 200ms ease
- Glow pulse: 2s ease-in-out infinite (status indicators)
- Skeleton loading: shimmer gradient, 1.5s linear infinite

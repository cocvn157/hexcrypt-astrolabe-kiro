# Design Language Steering — Refined Haunted Conservatory

## Color Palette
- **Obsidian Slate Canvas:** `#090B0E`
- **Engraved Panel Surface:** `#11141B`
- **Astrolabe Dial Well:** `#181D26`
- **Parchment-Ivory Primary Ink:** `#ECE7DC`
- **Secondary / Muted Ink:** `#A59F93` / `#6F6A61`
- **Horological Brass Accent:** `#C89B3C`
- **Semantic Statuses:** `#34D399` (Healthy Sage), `#E5A84B` (Aging Amber), `#F87171` (Critical / Compromised Crimson)
- **Hairline Borders:** `rgba(236, 231, 220, 0.08)` (resting) and `rgba(200, 155, 60, 0.36)` (active/selected)

## Anti-AI-Slop Constraints
- **Zero emojis** anywhere in the UI, labels, buttons, or headings; use `lucide-react` 16px stroke-1.5 icons and crisp SVG horological glyphs.
- **Zero purple/neon gradients**, zero radial blurred blobs, zero `animate-pulse` on static elements, zero exclamation marks in UI copy.
- **4px spacing grid** across all paddings, margins, and gaps; `tabular-nums` on every numeric countdown, blast-radius score, and hex digest.
- **Sentence-case labels** without wide-tracked uppercase shouting.

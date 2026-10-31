# 0018 — React + TypeScript + Tailwind inside Tauri 2; 1Password-like design

Status: superseded by [0025](0025-ui-slint-no-web-engine.md) · Date: 2026-08-23

> Superseded: ADR 0025 replaces React + Tauri 2 with Slint for the desktop and iOS apps (no web engine). The extension popup stays React + TypeScript.

## Context
Tauri 2 needs a web frontend; the brief wants "nice design" and a Rust core.

## Options considered
1. Svelte 5 + TS + Tailwind (recommended by the assistant for bundle size and
   popup startup).
2. **React + TS + Tailwind** — largest ecosystem, most familiar to
   contributors (author's choice).
3. SolidJS.
4. Leptos/Dioxus (all-Rust). Immature UI tooling; conflicts with the design
   priority.
5. Design reference: **1Password-like** (native-feeling, light/dark) vs a
   custom brand look vs utilitarian-first.

## Decision
Options 2 + 5-1Password-like. Tauri commands are a thin layer; no business
logic in TypeScript. A shared `packages/ui` serves desktop, extension popup,
and later mobile.

## Consequences
- Heavier bundle than Svelte; acceptable for a desktop app.
- One component set across surfaces keeps the design consistent.

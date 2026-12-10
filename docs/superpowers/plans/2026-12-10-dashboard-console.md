# Dashboard Console Restyle Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restyle the live dashboard into the analyst-console layout (A) in the Midnight cyan palette with local IBM Plex fonts, keeping every current behaviour.

**Architecture:** Same three files: `src/dashboard/static/index.html` (markup), `app.js` (data and rendering) and `src/dashboard/input.css`, built to `static/app.css` with the Tailwind standalone CLI. New: font files in `static/fonts/`, and one pytest that keeps the HTML ids and the script's `$("…")` lookups in step. No server, detector or payload changes.

**Tech Stack:** Vanilla ES6, Chart.js 4 (vendored), Tailwind v3 standalone CLI (`tools/tailwindcss.exe`), FastAPI static serving, pytest.

**Spec:** `docs/superpowers/specs/2026-12-10-dashboard-console-design.md`

## Global Constraints
- Vanilla ES6, Chart.js, pre-built Tailwind; no React, no Node.js, no CDN; nothing is loaded from the internet.
- Network data is set with `textContent` only.
- Status and severity colours always come with a symbol and a word; text uses the text colours, never severity colours.
- Text contrast ≥ 4.5:1 on the surfaces it sits on.
- Palette: page `#070D1A`, surface `#0D162A`, raised `#13203A`, border `#1E2C48`, text `#E4ECF7` / `#9DB0CC` / `#7A8DAB`, accent `#22D3EE`. Severity and status starting values: critical `#FF4D6D`, high `#FF9F43`, medium `#FBBF24`, ok `#2ECC71`. Recheck them, change any that fail, and record the change.
- Fonts: IBM Plex Sans and IBM Plex Mono, latin, weights 400/500/600, woff2, plus the OFL licence. Type scale 11/12/13/14/16/20/24 px.
- Rebuild CSS after every class change: `tools/tailwindcss.exe -c src/dashboard/tailwind.config.js -i src/dashboard/input.css -o src/dashboard/static/app.css --minify`.

## Review Focus
1. **No alerts yet** (fresh server): the headline row reads "All clear", with 0 active attacks and "0 of N watched". No panel is empty without a sentence saying why. Checked in Task 4, step 2.
2. **Several protected prefixes**, e.g. `10.10.0.0/24,192.168.1.0/24`, and a `/32`: the "watched" count is 254 + 254 and 1. Pinned by `hostsWatched` asserts in Task 3, step 1.
3. **Server down or reconnecting:** the pill says so. Packets per second shows "–", not a stale rate or a negative one. Checked in Task 4, step 2.
4. **Fonts missing or blocked:** the page falls back to system fonts without layout breakage (`font-display: swap`). Checked in Task 4, step 3.
5. **390 px wide:** no sideways page scroll. The rail becomes a top bar, the headline row has 2 columns, and the main grid stacks. Checked in Task 4, step 2.

---

### Task 1: Fonts, palette and the id guard test

**Files:**
- Create: `src/dashboard/static/fonts/` (6 woff2 files plus `OFL.txt`)
- Modify: `src/dashboard/input.css` (tokens, `@font-face`), `src/dashboard/tailwind.config.js` (colour names)
- Test: `tests/test_dashboard_static.py` (new), `tests/test_server.py:58` (asset list)

**Interfaces:**
- Produces:
  - CSS variables on `.viz-root`: `--page --surface --raised --line --ink --ink2 --ink3 --accent --critical --serious --warning --good`. The existing names stay; `--raised`, `--ink3` and `--accent` are new.
  - Tailwind colours with the same names: `page surface raised line ink ink2 ink3 accent`.
  - Font families `IBM Plex Sans` and `IBM Plex Mono`.

- [ ] **Step 1: Write the failing tests.** In `tests/test_dashboard_static.py`:
  - `test_script_ids_exist_in_page()`: read `index.html` and `app.js`. Every id in `$("…")` must appear as `id="…"` in the HTML.
  - `test_fonts_are_local()`: the 6 files `ibm-plex-{sans,mono}-latin-{400,500,600}-normal.woff2` and `OFL.txt` exist under `static/fonts/`. `input.css` has no `http://` or `https://`.

  In `tests/test_server.py`, add `"/fonts/ibm-plex-sans-latin-400-normal.woff2"` to the asset tuple.
- [ ] **Step 2: Run** `.venv/Scripts/python -m pytest -q tests/test_dashboard_static.py tests/test_server.py`. Expected: the font tests and the server test fail. The id test passes today, as the guard for later tasks.
- [ ] **Step 3: Copy the fonts.**
  - The six woff2 files come from `E:/Project/ThreatLens/frontend/node_modules/@fontsource/ibm-plex-{sans,mono}/files/`.
  - `OFL.txt` is the `LICENSE` from `@fontsource/ibm-plex-sans`.
- [ ] **Step 4: Update `input.css`.**
  - Add `@font-face` blocks with `font-display: swap`.
  - Change the `.viz-root` tokens to the Midnight values.
- [ ] **Step 5: Update `tailwind.config.js`.**
  - Add `raised`, `ink3` and `accent`.
  - Set `fontFamily.sans` to `["IBM Plex Sans", "system-ui", "Segoe UI", "sans-serif"]` and `mono` to `["IBM Plex Mono", "Consolas", "ui-monospace", "monospace"]`.
- [ ] **Step 6: Check the palette.**
  - Run the dataviz validator: `node <dataviz>/scripts/validate_palette.js "#FF4D6D,#FF9F43,#FBBF24,#2ECC71" --mode dark --surface "#0D162A"`.
  - Compute WCAG contrast for `#E4ECF7`, `#9DB0CC` and `#7A8DAB` on `#070D1A`, `#0D162A` and `#13203A`, using the validator's `contrast()` or a 5-line Python.
  - Any text colour below 4.5:1, or a severity mark below 3:1, gets lightened until it passes. Write the final values and ratios down for Task 4.
- [ ] **Step 7:** Rebuild the CSS, then run the step 2 tests. Expected: PASS.
- [ ] **Step 8: Commit.** `git add src/dashboard tests && git commit -m "Dashboard: Midnight palette and local IBM Plex fonts"`

### Task 2: Console layout (markup and styles)

**Files:**
- Modify: `src/dashboard/static/index.html`, `src/dashboard/input.css` (component classes)

**Interfaces:**
- Consumes: Task 1's tokens and fonts.
- Produces:
  - **Section ids** for the rail: `overview`, `attacks-sec`, `machines`, `sensor`.
  - **Headline ids:**
    - `kpi-status`, `kpi-status-sub`;
    - `kpi-active`, `kpi-active-sub`;
    - `kpi-hit`, `kpi-hit-sub`;
    - `kpi-rate`, `kpi-rate-sub`;
    - `kpi-lost`, `kpi-lost-sub`.
  - **Classes:** `.rail`, `.rail a` (44 px targets, `aria-label`), `.kpi`, `.kpi-status[data-state]`, `.chip` + `.chip-critical|-serious|-warning|-good|-neutral`.
  - **Every id `app.js` uses today stays**, except `banner`, `banner-icon`, `banner-h`, `banner-sub` and `banner-stats`. Those move into the status card as `kpi-status-icon`, `kpi-status`, `kpi-status-sub` and `topbar-net`. Task 3 renames the script's lookups to match.

- [ ] **Step 1: Write the markup.**
  - A grid of the rail (52 px) and the content.
  - **Rail:** 4 inline-SVG icon links to the section ids, with the current one marked.
  - **Top bar:** "Unidirectional IDS / Overview", the `conn` pill, and `topbar-net` in mono.
  - **Headline row** (`overview`): the wide status card, plus 4 KPI cards.
  - **Main grid:** left, the attacks panel (table, then the `c-level` chart moved under it); right, the detail panel.
  - **Machines section** (`hosts`), then the sensor `<details>`.
  - Keep the skip link, the `aria-live` on the status text, and the states key (under the headline row, small).
- [ ] **Step 2: Add the component classes to `input.css`,** matching the chosen mockup.
  - Panels: surface, 1 px border, 6 px radius. Headers: 13 px, weight 600.
  - Labels: 11 px uppercase, `--ink3`.
  - Table: 11 px uppercase headers; the selected row gets an accent tint and a 2 px inset accent bar.
  - Chips: tinted background (`color-mix` 14%), symbol and word.
  - Status card: tinted by `data-state` (critical, warning, good).
  - **Below 768 px:** the rail becomes a horizontal top strip, the KPI grid has 2 columns and the main grid stacks.
- [ ] **Step 3:** Rebuild the CSS. Run `pytest -q tests/test_dashboard_static.py`. Expected: the id test FAILS, naming the old banner ids. That's correct until Task 3.
- [ ] **Step 4:** No commit. Tasks 2 and 3 land together, because the page is broken between them.

### Task 3: Script: headline row, chips, likely source, chart styling

**Files:**
- Modify: `src/dashboard/static/app.js`

**Interfaces:**
- Consumes: the ids and classes from Task 2.
- Produces:
  - `hostsWatched(prefixes: string[]) -> number`: the sum over the prefixes of `2^(32-len) − 2`, with `/31` → 2 and `/32` → 1.
  - `renderKpis(attacks)`, replacing `renderBanner`.
  - `chip(text, status, symbol)`, replacing the badge where the mockup shows chips. `badge` stays for the legend and the sensor.

- [ ] **Step 1: Add the self-check.** Under `hostsWatched`, add asserts that run once at load:
  - `console.assert(hostsWatched(["10.10.0.0/24"]) === 254)`
  - `console.assert(hostsWatched(["10.10.0.0/24", "192.168.1.0/24"]) === 508)`
  - `console.assert(hostsWatched(["10.10.0.10/32"]) === 1)`
- [ ] **Step 2: Implement `renderKpis(attacks)`.**
  - **Status card:** the same state logic and sentences as today's `renderBanner`, setting `data-state` and the icon.
  - **Active:** the count of ongoing attacks, with "N so far" under it.
  - **Machines hit:** distinct hosts with an ongoing attack, with "of {hostsWatched} watched" under it.
  - **Packets/s:** the change in `health().packets` over the change in `uptime_s` between polls. Show "–" when there is no previous poll, after a reconnect, or when the change is ≤ 0.
  - **Packets lost:** `telemetry.drop_rate` as a %, with "last second" under it.
  - `topbar-net` gets the protected prefixes.
- [ ] **Step 3: Table.**
  - Severity becomes a chip (`▲ Critical`, `▲ High`, `● Medium`; ended attacks show `✓ Ended`).
  - The likely-source column is visible from 768 px.
  - Addresses use the `font-mono` class.
- [ ] **Step 4: Charts.**
  - Chart.js defaults: font family `IBM Plex Sans`, colour `--ink3`, border `--line`.
  - The series colour becomes `--accent` `#22D3EE`.
  - Zone fills keep the status colours at 10–15% alpha.
  - The last-5 cells use `color-mix` of the accent.
- [ ] **Step 5:** Run `pytest -q`. Expected: all pass, including the id guard.
- [ ] **Step 6: Commit.** `git add src/dashboard && git commit -m "Dashboard: analyst console layout"`

### Task 4: Browser check and records

**Files:**
- Modify: `reports/live-pipeline.md` (a "Console restyle" note with the palette and contrast values), `reports/final-report.md` §2.6 (one sentence)

- [ ] **Step 1:** Start the `dashboard-demo` and `dashboard-midattack` launch configurations (`.claude/launch.json`).
- [ ] **Step 2: Check at 1440×900, 1024×768 and 390×844.**
  - The page matches the mockup: rail, headline row, table and chart, detail panel.
  - Mid-attack: the red status card reads "Under attack: port scan on 10.10.0.10".
  - After the full demo: "All clear".
  - No sideways scroll at 390 (`documentElement.scrollWidth === clientWidth`).
  - Packets/s is never negative.
  - Review Focus 1 and 3:
    - Load the page before any alert, i.e. a fresh server on a capture with none, or right after start: it reads "All clear", 0 attacks and "0 of 254 watched".
    - Stop the server: the pill says it is reconnecting, and packets/s shows "–".
  - No console errors.
- [ ] **Step 3: Fonts.**
  - `document.fonts.check("13px 'IBM Plex Sans'")` is true after load.
  - Rename the fonts folder temporarily and reload: the layout still holds with system fonts. Then restore the folder.
- [ ] **Step 4: Five-second test.** A cold screenshot of the first screen answers "is something wrong, where, what".
- [ ] **Step 5:** Write the records. Run `pytest -q`. Commit and push.

# Dashboard restyle: analyst console in Midnight cyan

**Size:** a small change. A restyle of the existing page; no new features and no detector change.

## Intent
The 2026-12-09 redesign made the dashboard understandable, but it still looks plain and basic, not professional. The user compared it with the ThreatLens dashboard and wants that level of finish. From mockups, the user chose:
- **Layout A, the analyst console:** sidebar, headline numbers, attack table, detail panel.
- **The Midnight cyan palette.**

## Goals
- The page looks like a finished security product, at the level of ThreatLens.
- Everything the redesign added stays:
  - plain words;
  - attacks grouped per run;
  - the likely source;
  - evidence against normal ranges;
  - the threat-level zones;
  - the collapsed internals and sensor details;
  - keyboard use, and `textContent` for network data.

## Non-goals
- Multiple pages or routing.
- A light theme.
- New data or API changes.
- Any change to the detector or the alert payload.

## Anti-goals
- **Losing the five-second answer.** Polish that hides "is something wrong, where, what" makes it a failure.
- **Anything loaded from the internet** (fonts, CDN).
- **A larger runtime image,** or a dependency the edge box has to carry.

## Constraints
- CLAUDE.md and the tech-stack spec: vanilla ES6, Chart.js, pre-built Tailwind; no React, no Node.js, no CDN.
- Status colours always come with a symbol and a word.
- Text uses text colours, never severity colours.
- Contrast ≥ 4.5:1 for text.

## Approaches
1. **Keep the stack and restyle it.** *Chosen.*
   - Same files (`index.html`, `app.js`, `input.css` → `app.css`), rebuilt to layout A with the Midnight palette and IBM Plex fonts served locally.
   - No rule changes, and the edge image is untouched.
   - Cost: the console parts (sidebar, cards, tables) are written by hand.
2. **Rebuild in React and Vite, like ThreatLens.**
   - Same look; cleaner if the UI grows into several pages.
   - Breaks the project's written stack rule (CLAUDE.md, tech-stack spec, final report).
   - Adds about 160 npm packages to the supply chain of a security sensor's console, and a Node build step.
   - Rejected, because nothing on screen needs it.

**Why 1** (the user asked what a security specialist would choose). The look comes from CSS, fonts and layout, which option 1 delivers in full. For a sensor's management console, fewer third-party packages means less to audit and less to trust. Option 2 adds a rewrite, a rule change and a supply chain, with no visible gain.

## Decided
- **Layout A, as in the mockup:**
  - **Sidebar:** a slim icon rail with Overview, Attacks, Machines and Sensor. Single page, so the icons jump to sections.
  - **Top bar:** product name, the live/reconnecting status, the protected network.
  - **Headline row:**
    - Status, wide, tinted by state, with the plain sentence;
    - Active attacks;
    - Machines hit, out of the number watched (from the protected prefixes);
    - Packets per second;
    - Packets lost.
  - **Main, left:** the attack table (threat, target, likely source, started, lasted, severity chip) with the threat-level chart under it.
  - **Main, right:** the attack detail panel: explanation, likely source, evidence bars against normal, last-5-seconds strip, confidence, and the collapsed sections.
  - **Machines:** the cards move under the main grid, or into the Machines section of the rail.
  - **Sensor details:** stay as a collapsed strip.
- **Midnight cyan palette:** page `#070D1A`, surface `#0D162A`, raised `#13203A`, border `#1E2C48`, text `#E4ECF7` / `#9DB0CC` / `#7A8DAB`, accent `#22D3EE`. Severity and status colours are the mockup's starting values, rechecked as below.
- **Type:** IBM Plex Sans and IBM Plex Mono for addresses, ports and numbers, at weights 400/500/600, latin only.
  - The woff2 files are copied from ThreatLens's `@fontsource` packages into `src/dashboard/static/fonts/`, with the OFL licence file.
  - ThreatLens's type scale: 11/12/13/14/16/20/24 px.
- **Severity chips** as in the mockup: tinted background, coloured symbol and word.

## Left to the builder
- Exact spacing, the icon glyphs (inline SVG, no icon library), and chart styling details. Follow the dataviz skill, as the current page does.
- Check every severity, status and text colour against the Midnight surfaces with the dataviz validator and contrast checks. Adjust any value that fails, and note the change.
- Narrow screens: the rail collapses to a top bar, the headline row wraps to 2 columns, and the main grid stacks.

## Verification
- `pytest -q` passes.
- The demo and mid-attack captures are checked in the browser at 1440, 1024 and 390 px wide.
- A side-by-side look against the chosen mockup.
- The five-second test on the first screen.
- Contrast and palette checks recorded in `reports/live-pipeline.md`.

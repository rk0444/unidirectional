// Tailwind v3 standalone CLI config (task 5.1); build command in src/dashboard/input.css.
module.exports = {
  content: ["src/dashboard/static/index.html", "src/dashboard/static/app.js"],
  theme: {
    extend: {
      colors: {
        page: "var(--page)", surface: "var(--surface)", ink: "var(--ink)", ink2: "var(--ink2)", line: "var(--line)",
        raised: "var(--raised)", ink3: "var(--ink3)", accent: "var(--accent)",
      },
      fontFamily: {
        sans: ["IBM Plex Sans", "system-ui", "Segoe UI", "sans-serif"],
        mono: ["IBM Plex Mono", "Consolas", "ui-monospace", "monospace"],
      },
    },
  },
};

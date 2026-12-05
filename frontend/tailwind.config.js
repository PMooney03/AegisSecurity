export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#05070a",
        console: "#0b1016",
        panel: "#101820",
        line: "#1c2836",
        muted: "#8b9bb0",
        faint: "#5d6d80",
        teal: "#2ee6c8",
        amber: "#f0a202",
        critical: "#ff4d6a",
        moss: "#16382f",
      },
      fontFamily: {
        sans: ["IBM Plex Sans", "Segoe UI", "sans-serif"],
        mono: ["IBM Plex Mono", "Cascadia Mono", "Consolas", "monospace"],
      },
      boxShadow: {
        console: "0 30px 80px rgba(0,0,0,0.45)",
      },
    },
  },
  plugins: [],
};

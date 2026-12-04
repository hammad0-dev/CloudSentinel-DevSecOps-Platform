/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "sans-serif"],
      },
      // Shared palette lives in src/styles.css (:root); these names read it so Tailwind and CSS stay in sync.
      colors: {
        bgPage: "var(--bg-primary)",
        bgCard: "var(--bg-secondary)",
        bgInput: "var(--bg-tertiary)",
        bgHover: "var(--bg-hover)",
        borderMain: "var(--border)",
        borderSubtle: "var(--border-subtle)",
        textPrimary: "var(--text-primary)",
        textSecondary: "var(--text-secondary)",
        textTertiary: "var(--text-tertiary)",
        accent: "var(--accent)",
      },
      keyframes: {
        fadeSlideIn: {
          "0%": { opacity: 0, transform: "translateY(20px)" },
          "100%": { opacity: 1, transform: "translateY(0)" },
        },
      },
      animation: {
        fadeSlideIn: "fadeSlideIn 0.5s ease-in-out forwards",
      },
    },
  },
  plugins: [],
};

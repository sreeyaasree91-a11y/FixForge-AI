export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        github: {
          bg: "#0D1117",
          surface: "#161B22",
          border: "#30363D"
        },
        severity: {
          critical: "#E24B4A",
          high: "#EF9F27",
          medium: "#F0C060",
          info: "#378ADD"
        }
      }
    }
  },
  plugins: []
};

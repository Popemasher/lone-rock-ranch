import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./app/**/*.{ts,tsx}",
    "./components/**/*.{ts,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        ranch: {
          bg: "#f5f1e8",
          brown: "#5c4033",
          green: "#3f5d3a",
          gold: "#b8863b",
        },
      },
    },
  },
  plugins: [],
};
export default config;

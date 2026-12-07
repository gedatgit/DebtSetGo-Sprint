import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev only: forward /api to the Express server so the frontend can use
// relative URLs (same as production, where nginx does the forwarding).
const apiTarget = process.env.VITE_PROXY_TARGET || "http://localhost:8080";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: apiTarget, changeOrigin: true },
    },
  },
});

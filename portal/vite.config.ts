import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Backend to proxy API calls to in dev. Defaults to the docker-compose control
// plane (host port 18090 — see docker-compose.yml). Override with VITE_API_PROXY
// to point at a directly-run server (e.g. http://127.0.0.1:8080 for
// `ravn-server-dev` in the devenv shell, which binds loopback).
const apiTarget = process.env.VITE_API_PROXY || "http://127.0.0.1:18090";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5318,
    watch: {
      usePolling: true,
    },
    proxy: {
      "/api": { target: apiTarget, changeOrigin: true },
      "/auth/config": { target: apiTarget, changeOrigin: true },
      "/health": { target: apiTarget, changeOrigin: true },
      "/ready": { target: apiTarget, changeOrigin: true },
      "/openapi.json": { target: apiTarget, changeOrigin: true },
      "/ws": { target: apiTarget, changeOrigin: true, ws: true },
    },
  },
});

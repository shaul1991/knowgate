import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import path from "node:path";

export default defineConfig({
  plugins: [react()],
  base: "/status/",
  build: {
    outDir: path.resolve(__dirname, "../src/knowgate/status/dist"),
    emptyOutDir: true,
    sourcemap: false,
    cssCodeSplit: false,
  },
  server: {
    port: 5173,
    proxy: {
      "/status/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: true,
      },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test-setup.ts"],
  },
});

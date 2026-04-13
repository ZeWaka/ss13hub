import { copyFileSync } from "node:fs";
import { resolve } from "node:path";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [
    react(),
    {
      name: "copy-swa-config",
      apply: "build",
      closeBundle() {
        copyFileSync(
          resolve(__dirname, "../deploy/azure/staticwebapp.config.json"),
          resolve(__dirname, "dist/staticwebapp.config.json"),
        );
      },
    },
  ],
  css: {
    preprocessorOptions: {
      scss: {
        quietDeps: true,
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://localhost:3000",
        changeOrigin: true,
      },
    },
  },
});

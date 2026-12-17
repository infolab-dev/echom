import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const proxy = {
  "/api": {
    target: "https://echom.localtest.me:8443",
    changeOrigin: true,
    secure: false,
  },
  "/verify": {
    target: "https://echom.localtest.me:8443",
    changeOrigin: true,
    secure: false,
  },
};

export default defineConfig({
  plugins: [react()],
  server: { proxy },
  preview: { proxy },
  build: { sourcemap: false, emptyOutDir: true },
});

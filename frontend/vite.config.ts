import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

const SIGN_IN_PAGE = /^\/(login(\/[^/]*)?|set-password|admin\/login)\/?(\?.*)?$/;

// The dev server's version of app/middleware/spa_static.py: app.html for
// every page that isn't a sign-in page.
const pages: Plugin = {
  name: "yadt-pages",
  configureServer(server) {
    server.middlewares.use((request, _res, next) => {
      const req = request as { url?: string; headers: { accept?: string } };
      const url = req.url ?? "/";
      if (req.headers.accept?.includes("text/html") && !url.startsWith("/api") && !SIGN_IN_PAGE.test(url)) req.url = "/app.html";
      next();
    });
  },
};

// Two builds that share no files: the sign-in pages, public, and with
// `--mode app` the app itself, which the server only gives to a session.
export default defineConfig(({ mode }) => ({
  plugins: [react(), pages],
  ...(mode === "app"
    ? { publicDir: false as const, build: { outDir: "dist-app", assetsDir: "app-assets", rollupOptions: { input: "app.html" } } }
    : { build: { outDir: "dist" } }),
  server: {
    proxy: {
      "/api": "http://localhost:8000",
    },
  },
}));

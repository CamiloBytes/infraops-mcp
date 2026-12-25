import { fileURLToPath } from "node:url";
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const proxiedRoutes = ["/api", "/auth", "/mcp", "/graphql", "/healthz", "/readyz"];
const root = fileURLToPath(new URL("../", import.meta.url));

export default defineConfig(({ command, mode }) => {
  const env = command === "serve" ? loadEnv(mode, root, ["INFRAOPS_BACKEND_URL", "VITE_PORT"]) : {};
  const backend = env.INFRAOPS_BACKEND_URL || "http://127.0.0.1:3000";
  return {
    plugins: [react(), tailwindcss()],
    server: {
      host: "127.0.0.1",
      port: Number(env.VITE_PORT || 5173),
      strictPort: true,
      proxy: Object.fromEntries(proxiedRoutes.map((route) => [route, { target: backend, ws: route === "/api" }])),
    },
  };
});

import { config } from "./config.js";

if (!config.installed) {
  const { startSetupServer } = await import("./setup/index.js");
  await startSetupServer();
} else {
  const { startServer } = await import("./start.js");
  await startServer();
}

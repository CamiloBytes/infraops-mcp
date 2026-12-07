import type { ConnectorRegistry } from "../interfaces/server-connector.js";
import { SshConnector } from "./ssh-connector.js";
import { WinRmConnector } from "./winrm-connector.js";

export const connectors: ConnectorRegistry = {
  ssh: new SshConnector(),
  winrm: new WinRmConnector(),
};

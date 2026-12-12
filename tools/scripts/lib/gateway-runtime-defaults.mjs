import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const runtimeDefaultsPath = fileURLToPath(
  new URL("../../../crates/licoup-foundation/resources/gateway-runtime.json", import.meta.url),
);
const parsed = JSON.parse(readFileSync(runtimeDefaultsPath, "utf8"));
const port = parsed?.gateway_runtime?.default_port;
if (
  parsed?.schema !== "licoup.gateway-runtime.v1" ||
  !Number.isInteger(port) ||
  port <= 0 ||
  port > 65535
) {
  throw new Error("gateway_runtime_defaults_invalid");
}

export const DEFAULT_GATEWAY_PORT = String(port);
export const DEFAULT_GATEWAY_ORIGIN = `http://127.0.0.1:${port}`;

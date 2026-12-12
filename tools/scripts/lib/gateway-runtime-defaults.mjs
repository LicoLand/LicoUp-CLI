import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const runtimeDefaultsPath = fileURLToPath(
  new URL("../../../crates/licoup-foundation/resources/gateway-runtime.json", import.meta.url),
);

function hasOnlyKeys(value, keys) {
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

export function parseGatewayPort(raw) {
  const parsed = JSON.parse(raw);
  const port = parsed?.gateway_runtime?.default_port;
  if (
    !hasOnlyKeys(parsed, ["schema", "gateway_runtime"]) ||
    parsed.schema !== "licoup.gateway-runtime.v1" ||
    !hasOnlyKeys(parsed.gateway_runtime, ["default_port"]) ||
    !Number.isInteger(port) ||
    port <= 0 ||
    port > 65535
  ) {
    throw new Error("gateway_runtime_defaults_invalid");
  }
  return port;
}

const port = parseGatewayPort(readFileSync(runtimeDefaultsPath, "utf8"));
export const DEFAULT_GATEWAY_PORT = String(port);
export const DEFAULT_GATEWAY_ORIGIN = `http://127.0.0.1:${port}`;

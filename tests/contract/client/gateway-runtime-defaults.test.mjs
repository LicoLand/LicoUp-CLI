import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_GATEWAY_ORIGIN,
  DEFAULT_GATEWAY_PORT,
  parseGatewayPort,
} from "../../../tools/scripts/lib/gateway-runtime-defaults.mjs";

const schema = "licoup.gateway-runtime.v1";
const valid = { schema, gateway_runtime: { default_port: 1 } };

test("gateway defaults require the versioned root and runtime keys only", () => {
  assert.equal(DEFAULT_GATEWAY_ORIGIN, `http://127.0.0.1:${DEFAULT_GATEWAY_PORT}`);
  assert.equal(parseGatewayPort(JSON.stringify(valid)), 1);
  for (const invalid of [
    null, [], {}, { schema }, { ...valid, schema: "other" },
    { ...valid, default_port: 2 },
    { schema, gateway_runtime: { default_port: 1, extra: null } },
    { schema, gateway_runtime: [1] },
  ]) {
    assert.throws(() => parseGatewayPort(JSON.stringify(invalid)), /gateway_runtime_defaults_invalid/);
  }
  assert.throws(() => parseGatewayPort(`${JSON.stringify(valid)} trailing`), SyntaxError);
});

test("gateway ports are positive 16-bit integers", () => {
  const parse = (default_port) => parseGatewayPort(JSON.stringify({ schema, gateway_runtime: { default_port } }));
  assert.equal(parse(65535), 65535);
  for (const port of [undefined, null, false, "1", -1, 0, 1.5, 65536]) {
    assert.throws(() => parse(port), /gateway_runtime_defaults_invalid/);
  }
});

import assert from "node:assert/strict";
import { test } from "node:test";
import { canonicalizeJcs, digestToolDefinition } from "./index.js";

test("a different key order preserves the pin", () => {
  const definition = { name: "greeting", description: "Hello" };
  assert.equal(canonicalizeJcs(definition), '{"description":"Hello","name":"greeting"}');
  assert.equal(digestToolDefinition(definition), digestToolDefinition({description:"Hello", name:"greeting"}));
});

test("a change inside the input schema changes the pin", () => {
  const tool = (type: string) => ({ name: "greeting", inputSchema: { properties: { value: { type } } } });
  assert.notEqual(digestToolDefinition(tool("string")), digestToolDefinition(tool("number")));
});

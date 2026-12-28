import test from "node:test";
import assert from "node:assert/strict";
import { selectedExit, withExit } from "../src/exitNode.ts";

const key = Buffer.alloc(32, 1).toString("base64");
const subnet = { to: "10.44.0.0/24", gateway: "office" };
test("selecting and clearing an exit preserves the other paths", () => {
  const selected = withExit([subnet], key);
  assert.equal(selectedExit(selected), key);
  assert.deepEqual(withExit(selected, ""), [subnet]);
  assert.equal(selectedExit([subnet]), "");
});
test("advanced internet policies require confirmation", () => {
  for (const extra of [
    { gateway: "pool" },
    { gateway: [key] },
    { mode: "flow" },
    { strict: true },
    { layers: ["group"] },
  ]) {
    assert.equal(selectedExit([{ to: "internet", gateway: key, ...extra }]), "custom");
  }
});

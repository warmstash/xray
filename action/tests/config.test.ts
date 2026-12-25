import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import { presetGroups, resolveCollectorGroups } from "../src/config";

describe("config presets & collector groups", () => {
  it("resolves all four presets cleanly", () => {
    assert.deepEqual(presetGroups("minimal"), ["system"]);
    assert.deepEqual(presetGroups("lite"), ["system", "placement", "github"]);
    assert.deepEqual(presetGroups("standard"), [
      "system",
      "placement",
      "github",
      "processes",
      "network",
      "workspace",
    ]);
    assert.deepEqual(presetGroups("deep"), [
      "system",
      "placement",
      "github",
      "processes",
      "network",
      "workspace",
      "tools",
    ]);
  });

  it("applies delta tokens onto presets and protects system", () => {
    assert.deepEqual(
      resolveCollectorGroups("standard", "+tools,-workspace,-system"),
      ["system", "placement", "github", "processes", "network", "tools"],
    );
    assert.deepEqual(resolveCollectorGroups("minimal", "+placement,+github"), [
      "system",
      "placement",
      "github",
    ]);
  });

  it("accepts explicit bare lists and always retains system", () => {
    assert.deepEqual(resolveCollectorGroups("standard", "placement, github"), [
      "system",
      "placement",
      "github",
    ]);
  });

  it("fails open to preset on mixed delta+bare or unknown group tokens", () => {
    assert.deepEqual(
      resolveCollectorGroups("lite", "placement,+tools"),
      presetGroups("lite"),
    );
    assert.deepEqual(
      resolveCollectorGroups("standard", "+nonexistent"),
      presetGroups("standard"),
    );
  });
});

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { compareVersions, formatUpdateResult, runUpdate, UP_TO_DATE } from "../src/commands/update.js";

const current = (JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string }).version;
const [major, minor] = current.split(".");
const next = major + "." + (Number(minor) + 1) + ".0";

async function registryServer(version: string): Promise<{ base: string; close: () => Promise<void> }> {
  const server = http.createServer((request, response) => {
    if (request.url === "/openpitstop/latest") {
      response.setHeader("content-type", "application/json");
      response.end(JSON.stringify({ version }));
      return;
    }
    response.statusCode = 404;
    response.end(JSON.stringify({ error: "not found" }));
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const port = (server.address() as AddressInfo).port;
  return {
    base: "http://127.0.0.1:" + port,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

test("version comparison handles patches, prereleases and newer installs", () => {
  assert.equal(compareVersions("1.12.0", "1.11.0"), 1);
  assert.equal(compareVersions("1.11.0", "1.11.0"), 0);
  assert.equal(compareVersions("1.10.9", "1.11.0"), -1);
  assert.equal(compareVersions("1.12.0-beta.2", "1.12.0-beta.1"), 1);
  assert.equal(compareVersions("1.12.0", "1.12.0-beta.9"), 1);
  assert.equal(compareVersions("1.12.0-beta.1", "1.12.0"), -1);
  assert.equal(compareVersions("1.12.0+build.7", "1.12.0"), 0);
  assert.notEqual(compareVersions("1.12.0evil", "1.12.0"), 0);
});

test("update check reports the available release without installing", async () => {
  const registry = await registryServer(next);
  try {
    const result = await runUpdate({ check: true, registry: registry.base });
    assert.equal(result.current, current);
    assert.equal(result.latest, next);
    assert.equal(result.upToDate, false);
    assert.equal(result.updated, false);
    assert.match(result.message, /Update available/);
  } finally {
    await registry.close();
  }
});

test("update says the exact up-to-date sentence when versions match", async () => {
  const registry = await registryServer(current);
  try {
    const result = await runUpdate({ check: true, registry: registry.base });
    assert.equal(result.upToDate, true);
    assert.equal(result.message, UP_TO_DATE);
    assert.equal(formatUpdateResult(result), "You're up to date with OpenPitStop!!");
  } finally {
    await registry.close();
  }
});

test("update dry-run never invokes npm", async () => {
  const registry = await registryServer("9.9.9");
  try {
    const result = await runUpdate({ dryRun: true, registry: registry.base });
    assert.equal(result.updated, false);
    assert.match(result.message, /would run npm install -g openpitstop@latest/);
  } finally {
    await registry.close();
  }
});

test("update treats a locally newer build as current instead of downgrading", async () => {
  const registry = await registryServer("0.0.1");
  try {
    const result = await runUpdate({ registry: registry.base });
    assert.equal(result.updated, false);
    assert.equal(result.upToDate, true);
    assert.equal(result.message, UP_TO_DATE);
  } finally {
    await registry.close();
  }
});

test("update rejects an invalid registry instead of guessing", async () => {
  await assert.rejects(() => runUpdate({ check: true, registry: "not a url" }), /Invalid registry URL/);
});

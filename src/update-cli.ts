#!/usr/bin/env node
import { updateCli } from "./commands/update.js";

updateCli(process.argv.slice(2)).catch((error: unknown) => {
  console.error("OpenPitStop update failed: " + (error instanceof Error ? error.message : String(error)));
  process.exitCode = 1;
});

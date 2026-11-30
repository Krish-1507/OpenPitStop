#!/usr/bin/env node
import { updateCli, updateErrorExitCode } from "./commands/update.js";

updateCli(process.argv.slice(2)).catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error("OpenPitStop update failed: " + message);
  // Bad flags, registries and tags are usage errors (2), not network/install
  // failures (1).
  process.exitCode = updateErrorExitCode(message);
});

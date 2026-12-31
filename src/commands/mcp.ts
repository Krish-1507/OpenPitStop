import { Command } from "commander";
import { createMcpHandler } from "../mcp/protocol.js";
import { mcpTools } from "../mcp/tools.js";
import { serveStdio } from "../mcp/stdio.js";
import { packageVersion } from "../packageVersion.js";

/**
 * `pitstop mcp` — OpenPitStop as a Model Context Protocol stdio server.
 *
 * Coding agents get tools to inspect the repo and read verification evidence,
 * but the release gate still reasons over sealed evidence: an agent cannot
 * declare its own work verified by calling a tool. stdout is the protocol
 * channel; diagnostics go to stderr only.
 */
export const mcp = new Command("mcp")
  .description(
    "Run OpenPitStop as an MCP stdio server: expose understand/map/scan/release-gate/reproduce/bench " +
      "tools to any MCP-capable coding agent. Point the agent's MCP client at `pitstop mcp`.",
  )
  .action(async () => {
    const handle = createMcpHandler({
      serverInfo: { name: "openpitstop", version: packageVersion() },
      tools: mcpTools(process.cwd()),
    });
    await serveStdio(handle);
  });

export default mcp;

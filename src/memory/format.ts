import chalk from "chalk";
import type { MemoryType } from "./store.js";

export function memoryTypeColor(type: MemoryType): (text: string) => string {
  switch (type) {
    case "decision":
      return chalk.cyan;
    case "fix":
      return chalk.green;
    case "rejection":
      return chalk.red;
  }
}

import path from "node:path";
import chalk from "chalk";

interface RouteLike {
  method: string;
  path: string;
  file: string;
  line: number;
  privileged?: boolean;
  sensitive?: boolean;
}

export function renderHeader(lines: string[], title: string, repo: string): void {
  lines.push(chalk.bold(title));
  lines.push(chalk.dim(path.relative(process.cwd(), repo) || "."));
  lines.push("");
}

export function renderRouteSection(
  lines: string[],
  heading: string,
  routes: RouteLike[],
  emptyText: string,
  limit = 80,
): void {
  lines.push(chalk.bold(heading));
  if (routes.length === 0) lines.push(chalk.dim(`  ${emptyText}`));
  for (const route of routes.slice(0, limit)) {
    const flag = route.privileged
      ? chalk.yellow(" privileged-candidate")
      : route.sensitive
        ? chalk.yellow(" sensitive")
        : "";
    lines.push(`  ${route.method.padEnd(6)} ${route.path}${flag} — ${route.file}:${route.line}`);
  }
  if (routes.length > limit) lines.push(chalk.dim(`  … ${routes.length - limit} more`));
  lines.push("");
}

export function renderListSection(
  lines: string[],
  heading: string,
  entries: string[],
  emptyText: string,
): void {
  lines.push(chalk.bold(heading));
  lines.push(entries.length ? entries.map((entry) => `  ${entry}`).join("\n") : chalk.dim(`  ${emptyText}`));
  lines.push("");
}

export function renderLimits(lines: string[], limits: string[]): void {
  lines.push(chalk.dim("Limits:"));
  for (const limit of limits) lines.push(chalk.dim(`  - ${limit}`));
}

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { analyzeSecurityStatic } from "../src/analyzers/securityStatic.js";
import { analyzeInterproceduralTaint } from "../src/analyzers/interproceduralTaint.js";
import { analyzeTypeAwareTaint } from "../src/analyzers/typeAwareTaint.js";
import { analyzeStatic } from "../src/pen/static.js";
import { tmpRepo } from "./helpers/initRepo.js";

function categories(issues: Array<{ category?: string }>): string[] {
  return issues.map((i) => i.category).filter((c): c is string => Boolean(c));
}

test("issue 16: RegExp.exec is not command injection in static and taint passes", async () => {
  const dir = tmpRepo({
    "src/parser.ts": `
export function parse(req: any) {
  const match = /^[a-z]+$/.exec(req.query.name);
  const nested = /^[0-9]+$/.exec(req.query.id)?.[0];
  const assigned = pattern.exec(req.query.slug);
  return [match, nested, assigned];
}
`,
  });
  try {
    assert.deepEqual(categories(analyzeSecurityStatic(dir)), []);
    assert.deepEqual(categories(analyzeInterproceduralTaint(dir)), []);
    const typed = await analyzeTypeAwareTaint(dir);
    assert.deepEqual(categories(typed.issues), []);
    assert.ok(!analyzeStatic(dir).findings.some((f) => f.type === "command-injection"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("command-injection true positives still fire for child_process receivers", () => {
  const dir = tmpRepo({
    "src/run.js": `
const { exec } = require("child_process");
const cp = require("child_process");
exec("git log " + req.query.commit);
require("child_process").exec(\`git show \${req.query.commit}\`);
cp.exec("ls " + req.query.dir);
`,
  });
  try {
    const staticFindings = analyzeSecurityStatic(dir).filter((i) => i.category === "command-injection");
    assert.ok(staticFindings.length >= 2, JSON.stringify(staticFindings));
    const penFindings = analyzeStatic(dir).findings.filter((f) => f.type === "command-injection");
    assert.ok(penFindings.length >= 1, JSON.stringify(penFindings));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("issue 16: Drizzle bound sql templates and hard-coded sql.raw are not SQL injection", () => {
  const dir = tmpRepo({
    "src/orders.ts": `
import { sql } from "drizzle-orm";
export async function list(db: any, tenantId: string, desc: boolean) {
  const rows = await db.execute(sql\`select * from orders where tenant_id = \${tenantId}\`);
  const column = sql.raw("d.created_at");
  const order = sql.raw(desc ? "d.created_at" : "d.title");
  const sortColumn = desc ? sql.raw("d.created_at") : sql.raw("d.title");
  const follow = sql\`order by \${sortColumn}\`;
  return { rows, column, order, follow };
}
`,
  });
  try {
    assert.ok(!categories(analyzeSecurityStatic(dir)).includes("sql-injection"));
    assert.ok(!analyzeStatic(dir).findings.some((f) => f.type === "sql-injection"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("issue 16: escaped JSON-LD dangerouslySetInnerHTML is not XSS; dynamic HTML still is", () => {
  const safe = tmpRepo({
    "src/Seo.tsx": `
const structuredData = { "@context": "https://schema.org", name: "Demo" };
export function Seo() {
  return (
    <script
      type="application/ld+json"
      dangerouslySetInnerHTML={{ __html: JSON.stringify(structuredData).replace(/</g, "\\\\u003c") }}
    />
  );
}
`,
  });
  const unsafe = tmpRepo({
    "src/Seo.tsx": `
export function Seo(req: any) {
  return <div dangerouslySetInnerHTML={{ __html: req.query.html }} />;
}
`,
  });
  try {
    assert.ok(!categories(analyzeSecurityStatic(safe)).includes("xss"));
    assert.ok(!analyzeStatic(safe).findings.some((f) => f.type === "xss-sink"));
    assert.ok(categories(analyzeSecurityStatic(unsafe)).includes("xss"));
    assert.ok(analyzeStatic(unsafe).findings.some((f) => f.type === "xss-sink"));
  } finally {
    fs.rmSync(safe, { recursive: true, force: true });
    fs.rmSync(unsafe, { recursive: true, force: true });
  }
});

test("issue 16: .env* gitignore glob with a negated example protects .env", () => {
  const dir = tmpRepo({
    ".env": "DATABASE_URL=postgres://app:pass@db.internal:5432/app\n",
    ".env.example": "DATABASE_URL=postgres://app:pass@db.internal:5432/app\n",
    ".gitignore": ".env*\n!.env.example\n",
  });
  try {
    assert.ok(!categories(analyzeSecurityStatic(dir)).includes("secret"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("issue 16: placeholder secrets in test specs are skipped", () => {
  const dir = tmpRepo({
    "src/config.test.ts": `
const apiKey = "incorrect-api-key-value";
const password = "test-password-value";
const token = "wrong-token-value-123456";
const rot = "not-a-real-rotating-secret";
const dbPassword = "test-database-password";
`,
  });
  try {
    assert.ok(!categories(analyzeSecurityStatic(dir)).includes("secret"));
    assert.ok(!categories(analyzeSecurityStatic(dir)).includes("database"));
    assert.ok(!analyzeStatic(dir).findings.some((f) => f.type === "hardcoded-secret"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("issue 16: generated Flutter and generated-header files are not scanned", () => {
  const dir = tmpRepo({
    "web/flutter.js": `fetch(\`https://cdn.example.com/\${target}\`);\n`,
    "web/flutter_bootstrap.js": `fetch(\`https://cdn.example.com/\${target}\`);\n`,
    "src/generated/client.ts": `// Code generated by tool. DO NOT EDIT.\nfetch(\`https://cdn.example.com/\${target}\`);\n`,
  });
  try {
    assert.ok(!categories(analyzeSecurityStatic(dir)).includes("ssrf"));
    assert.ok(!analyzeStatic(dir).findings.some((f) => f.type === "ssrf"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("issue 16: packaging duplicate trees are skipped and identical copies deduplicated", () => {
  const secret = `const apiKey = "sk-1234567890abcdefghijklmnop";\n`;
  const dir = tmpRepo({
    "src/app.js": secret,
    "installer-payload/src/app.js": secret,
    "dist-payload/src/app.js": secret,
    "copy/src/app.js": secret,
  });
  try {
    const staticSecrets = analyzeSecurityStatic(dir).filter((i) => i.category === "secret");
    assert.deepEqual(staticSecrets.map((i) => i.file?.replace(/\\/g, "/")), ["src/app.js"]);
    const penSecrets = analyzeStatic(dir).findings.filter((f) => f.type === "hardcoded-secret");
    assert.equal(penSecrets.length, 1, JSON.stringify(penSecrets.map((f) => f.file)));
    assert.equal(path.basename(penSecrets[0].file ?? ""), "app.js");
    assert.ok(!String(penSecrets[0].file).replace(/\\/g, "/").includes("installer-payload/"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

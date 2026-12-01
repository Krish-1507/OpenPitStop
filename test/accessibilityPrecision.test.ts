import test from "node:test";
import assert from "node:assert/strict";
import { lintJsx } from "../src/analyzers/accessibility.js";

const FILE = "src/Portfolio.tsx";

test("static JSX: arrow functions and comparisons do not hide later attributes", () => {
  const source = `
export function Portfolio({ items, open, onClose }: Props) {
  return (
    <main>
      <a href="/projects" onClick={(e) => { e.preventDefault(); }}>
        <div>Six projects in total</div>
      </a>

      <a
        href={link.href}
        target={index > 0 ? "_blank" : undefined}
        aria-label={\`\${link.label} - opens in new tab\`}
      >
        <span>{link.label}</span>
      </a>

      <button type="button" onClick={() => setOpen(true)} aria-label="Dismiss">
        <X />
      </button>

      <button type="button" onClick={() => askAbout("Krish")}>
        <span>Ask about Krish</span>
      </button>

      <button type="button" onClick={() => send(query)}>
        <span>{query}</span>
      </button>

      <div aria-hidden="true" onClick={() => onClose()} />

      <div className="backdrop" onClick={() => onClose()}>
        <div role="dialog" aria-modal="true" onClick={(event) => event.stopPropagation()}>
          <button aria-label="Close dialog" onClick={() => onClose()}>x</button>
        </div>
      </div>

      <div role="dialog" aria-modal="true" onClick={(event) => event.stopPropagation()}>
        <button aria-label="Close dialog" onClick={() => onClose()}>x</button>
      </div>
    </main>
  );
}
`;
  assert.deepEqual(lintJsx(source, FILE, ""), []);
});

test("static JSX: a real unlabelled clickable container is still reported", () => {
  const source = `export function Card() {
  return (
    <div onClick={() => openCard()}>
      <span>Open</span>
    </div>
  );
}`;
  const issues = lintJsx(source, FILE, "");
  assert.equal(issues.length, 1);
  assert.match(issues[0].description, /clickable <div> is not keyboard-accessible/);
  assert.equal(issues[0].line, 3);
});

test("static JSX: icon-only controls without a name are still reported", () => {
  const source = `export function Close() {
  return (
    <button type="button" onClick={() => close()}>
      <span aria-hidden="true">×</span>
    </button>
  );
}`;
  const issues = lintJsx(source, FILE, "");
  assert.equal(issues.length, 1);
  assert.match(issues[0].description, /button> has no accessible label/);
  assert.equal(issues[0].line, 3);
});

test("static JSX: nested element names and img alt are accepted", () => {
  const source = `export function Controls() {
  return (
    <>
      <button type="button" aria-label="Search"><svg aria-hidden="true" /></button>
      <a href="/"><img src="/logo.svg" alt="Home" /></a>
      <button type="button"><img src="/close.svg" alt="Close" /></button>
    </>
  );
}`;
  assert.deepEqual(lintJsx(source, FILE, ""), []);
});

test("static JSX: input value names submit controls and hidden inputs are ignored", () => {
  const source = `export function Form() {
  return (
    <form>
      <input type="hidden" name="token" value="abc" />
      <input type="submit" value="Search" />
      <input type="button" value="Close" />
      <input type="text" aria-label="Email" />
    </form>
  );
}`;
  assert.deepEqual(lintJsx(source, FILE, ""), []);
});

test("static JSX: aria-hidden subtrees are not audited as visible controls", () => {
  const source = `export function Decorative() {
  return (
    <div aria-hidden="true">
      <div onClick={() => select()}>Decorative layer</div>
      <img src="/sparkle.svg" />
    </div>
  );
}`;
  assert.deepEqual(lintJsx(source, FILE, ""), []);
});

test("static JSX: names inside aria-hidden descendants do not label a control", () => {
  const source = `export function Close() {
  return (
    <button type="button">
      <span aria-hidden="true"><img src="/close.svg" alt="Decorative" /></span>
    </button>
  );
}`;
  const issues = lintJsx(source, FILE, "");
  assert.equal(issues.length, 1);
  assert.match(issues[0].description, /button> has no accessible label/);
});

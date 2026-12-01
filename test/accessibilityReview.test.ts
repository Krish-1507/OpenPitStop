import test from "node:test";
import assert from "node:assert/strict";
import { lintJsx } from "../src/analyzers/accessibility.js";

const FILE = "src/Portfolio.tsx";

test("JSX scanner: comments and strings are not markup", () => {
  const source = `export function Example() {
  const markup = "<img src='/fake.png'>";
  // <img src="/also-fake.png" />
  /* <button onClick={() => go()}>fake</button> */
  return (
    <div>
      <p>{markup}</p>
      <p>{"not a tag: <span onClick={go}>"}</p>
    </div>
  );
}`;
  assert.deepEqual(lintJsx(source, FILE, ""), []);
});

test("JSX scanner: translation expressions and labels count as names", () => {
  const source = `export function Form({ t }: Props) {
  return (
    <form>
      <button type="button" onClick={() => save()}>{t("common.save")}</button>
      <label>
        <input type="checkbox" name="remember" /> Remember me
      </label>
      <label htmlFor="email">Email</label>
      <input id="email" type="email" />
    </form>
  );
}`;
  assert.deepEqual(lintJsx(source, FILE, ""), []);
});

test("JSX scanner: a plain click-to-close backdrop is not a control", () => {
  const source = `export function Modal({ onClose }: Props) {
  return (
    <div className="backdrop" onClick={onClose} />
  );
}`;
  assert.deepEqual(lintJsx(source, FILE, ""), []);
});

test("JSX scanner: keyboard handling without a role names the real gap", () => {
  const source = `export function Row({ go }: Props) {
  return (
    <span tabIndex={0} onKeyDown={(event) => handle(event)} onClick={() => go()}>
      Open
    </span>
  );
}`;
  const issues = lintJsx(source, FILE, "");
  assert.equal(issues.length, 1);
  assert.match(issues[0].description, /has keyboard handling but no role/);
  assert.doesNotMatch(issues[0].description, /is not keyboard-accessible/);
});

test("JSX scanner: 8k elements stay linear", () => {
  const rows = Array.from({ length: 4000 }, (_, i) =>
    `<button type="button" aria-label="Row ${i}" onClick={() => select(${i})}><span>Row ${i}</span></button>`,
  ).join("\n");
  const source = `export function Rows() {
  return (
    <div>
${rows}
    </div>
  );
}`;
  const started = performance.now();
  const issues = lintJsx(source, FILE, "");
  const elapsed = performance.now() - started;
  assert.deepEqual(issues, []);
  assert.ok(elapsed < 3000, `8k-element scan took ${Math.round(elapsed)}ms`);
});

// Run with: node --test tests/split.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { handle } from "../apps/split/app.mjs";

const run = (total, names) => handle({ viewer: "Ana", form: { total: [total], names: [names] } });

test("shares add up to the total", () => {
  const amounts = [...run("10", "a,b,c").matchAll(/: \$(\d+\.\d\d)/g)].map((m) => Number(m[1]));
  assert.deepEqual(amounts, [3.34, 3.33, 3.33]);
});

test("typed text cannot inject HTML", () => {
  assert.ok(!run("5", '<script>x</script>,"><img>').includes("<script>"));
});

test("empty or junk input shows just the form", () => {
  assert.ok(!run("abc", "").includes("Each person pays"));
});

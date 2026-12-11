// The JavaScript wrapper: handle() may return an HTML string or { html, saved }.
import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

test("both kinds of reply come through the wrapper", async () => {
  const folder = mkdtempSync(join(tmpdir(), "sc-"));
  copyFileSync(new URL("../runtime-node/index.mjs", import.meta.url), join(folder, "index.mjs"));
  writeFileSync(join(folder, "app.mjs"),
    "export const handle = ({ saved }) => saved ? { html: 'b', saved: { n: saved.n + 1 } } : 'a';");
  const { handler } = await import(pathToFileURL(join(folder, "index.mjs")));
  assert.deepEqual(await handler({}), { html: "a" });
  assert.deepEqual(await handler({ saved: { n: 1 } }), { html: "b", saved: { n: 2 } });
});

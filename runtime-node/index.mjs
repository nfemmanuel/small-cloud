// Wraps a builder's app.mjs so it can run as a function. The builder only writes handle().
import { handle } from "./app.mjs";

export const handler = async (event) => {
  const out = await handle(event); // an HTML string, or { html, saved }
  return typeof out === "string" ? { html: out } : out;
};

// Wraps a builder's app.mjs so it can run as a function. The builder only writes handle().
import { handle } from "./app.mjs";

export const handler = async (event) => ({ html: await handle(event) });

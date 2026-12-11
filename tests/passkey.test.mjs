// Run with: node --test tests/passkey.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { check, handler } from "../passkey/verify.mjs";
import { authenticator } from "./authenticator.mjs";

const site = { challenge: "abc123", origin: "https://app.example", rpId: "app.example" };
const owner = authenticator();
const login = (changes = {}, who = owner) =>
  check({ kind: "login", ...site, publicKey: owner.publicKey, response: who.reply("login", { ...site, ...changes }) });

test("registering with a verified person passes", () => {
  assert.equal(check({ kind: "register", ...site, response: owner.reply("register", site) }).ok, true);
});

test("the right key passes", () => assert.equal(login().ok, true));
test("another key is refused", () => assert.equal(login({}, authenticator()).why, "bad signature"));
test("an old challenge is refused", () => assert.equal(login({ challenge: "old" }).why, "wrong challenge"));
test("another site's origin is refused", () => assert.equal(login({ origin: "https://evil.example" }).why, "wrong site"));
test("a key for another site is refused", () => assert.equal(login({ rpId: "evil.example" }).why, "key is for another site"));
test("no user verification is refused", () => assert.equal(login({ flags: 0x01 }).why, "person was not verified"));
test("a registration reply can't sign in", () => assert.equal(login({ type: "webauthn.create" }).why, "wrong type"));

test("junk is refused without crashing", async () => {
  assert.equal((await handler({ kind: "login", ...site, response: {} })).ok, false);
});

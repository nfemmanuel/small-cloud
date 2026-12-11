// Walks through a real --passkey link with a software passkey. check_live.py runs this.
// Reads the link and its setup code from the LINK and CODE environment variables and prints [[label, passed], ...].
import { authenticator } from "../tests/authenticator.mjs";

const link = process.env.LINK;
const { origin, hostname: rpId } = new URL(link);
const results = [];
const check = (label, ok) => results.push([label, Boolean(ok)]);
const opened = (page) => page.includes("Team comp checker</h1>");

async function visit(cookie) {
  const r = await fetch(link, { headers: cookie ? { cookie } : {} });
  return r.text();
}

async function post(message) {
  const r = await fetch(link, { method: "POST", body: JSON.stringify(message) });
  return { status: r.status, data: await r.json(), cookie: r.headers.getSetCookie()[0]?.split(";")[0] };
}

// Ask for a challenge, then answer it as `who`, claiming the passkey id `id`.
async function answer(who, kind, id = who.id, code) {
  const { data } = await post({ sc_action: "start", code });
  return post({ sc_action: "finish", id, response: who.reply(kind, { challenge: data.challenge, origin, rpId }) });
}

const owner = authenticator(), stranger = authenticator();

const first = await visit();
check("passkey link asks to set one up", first.includes("Set up a passkey") && !opened(first));
const code = process.env.CODE;
const without = await post({ sc_action: "start" });
check("no passkey can be set up without the code", without.status === 403 && !without.data.challenge);
const wrong = String((Number(code) + 1) % 1e6).padStart(6, "0");
check("a wrong code gets no challenge", (await post({ sc_action: "start", code: wrong })).data.error === "wrong code");
const made = await answer(owner, "register", owner.id, code);
check("first visit registers a passkey", made.status === 200 && made.cookie);
check("app opens with the session cookie", opened(await visit(made.cookie)));
const bare = await visit();
check("the link alone no longer opens the app", bare.includes("Use the passkey") && !opened(bare));
check("a second passkey is refused", (await answer(stranger, "register")).status === 403);
const forged = await answer(stranger, "login", owner.id);
check("a forged signature is refused", forged.status === 403 && !forged.cookie);
const again = await answer(owner, "login");
check("the owner can sign in again", again.status === 200 && opened(await visit(again.cookie)));

console.log(JSON.stringify(results));

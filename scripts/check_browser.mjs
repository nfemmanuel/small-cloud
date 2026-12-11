// Walks through the demo in a real (headless) browser against the live deployment, with a virtual passkey.
// Usage (from repo root):  node scripts/check_browser.mjs      Needs Edge or Chrome already installed.
// Uses the share page like a person would, and removes every link it makes. Never prints a link or a code.
// Only Node's built-ins: the browser is driven over its DevTools protocol through a WebSocket.
import { spawn, execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BROWSER = [process.env.BROWSER,
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Google/Chrome/Application/chrome.exe"].find((p) => p && existsSync(p));
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const python = (...args) => execFileSync("python", args, { encoding: "utf8" });
let failed = 0;
const check = (label, ok) => { console.log(ok ? "pass" : "FAIL", label); if (!ok) failed++; };

async function until(what, test, seconds = 60) {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(250)) {
    const found = await test().catch(() => false); // a page that is mid-load can't answer yet
    if (found) return found;
  }
  throw new Error(`timed out waiting for ${what}`);
}

// One browser with its own empty profile.
async function launch() {
  const profile = mkdtempSync(join(tmpdir(), "sc-browser-"));
  const child = spawn(BROWSER, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`,
    "--no-first-run", "--no-default-browser-check", "about:blank"], { stdio: "ignore" });
  const [port, path] = await until("the browser", async () => {
    const lines = readFileSync(join(profile, "DevToolsActivePort"), "utf8").split("\n");
    return lines[1] && lines;
  });
  const socket = new WebSocket(`ws://127.0.0.1:${port}${path}`);
  await new Promise((open, fail) => { socket.onopen = open; socket.onerror = fail; });
  const waiting = new Map();
  let last = 0;
  socket.onmessage = ({ data }) => {
    const m = JSON.parse(data);
    if (!waiting.has(m.id)) return;
    const [done, fail] = waiting.get(m.id);
    waiting.delete(m.id);
    m.error ? fail(new Error(m.error.message)) : done(m.result);
  };
  const send = (method, params = {}, sessionId) => new Promise((done, fail) => {
    waiting.set(++last, [done, fail]);
    socket.send(JSON.stringify({ id: last, method, params, sessionId }));
  });

  // A tab. isPrivate: in its own private window. Every tab gets a pretend fingerprint reader.
  async function tab(isPrivate = false) {
    const context = isPrivate ? (await send("Target.createBrowserContext")).browserContextId : undefined;
    const { targetId } = await send("Target.createTarget", { url: "about:blank", browserContextId: context });
    const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
    const cdp = (method, params) => send(method, params, sessionId);
    await cdp("WebAuthn.enable");
    const { authenticatorId } = await cdp("WebAuthn.addVirtualAuthenticator", { options: {
      protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true } });
    const run = async (js) => (await cdp("Runtime.evaluate",
      { expression: js, returnByValue: true, awaitPromise: true, userGesture: true })).result.value;
    const text = () => run("document.body.innerText");
    const sees = (words, seconds) => until(`"${words}"`, async () => (await text()).includes(words), seconds);
    return { run, text, sees, cdp,
      go: (url) => cdp("Page.navigate", { url }),
      reload: async () => { await run("window.old = true"); await cdp("Page.reload");
        await until("the reload", () => run("!window.old && document.readyState === 'complete'")); },
      click: (label) => run(`[...document.querySelectorAll('button')].find(b => b.textContent === ${JSON.stringify(label)}).click()`),
      passkeys: async () => (await cdp("WebAuthn.getCredentials", { authenticatorId })).credentials.length };
  }
  const close = async () => {
    send("Browser.close").catch(() => {});
    await new Promise((done) => (child.exitCode === null ? child.once("exit", done) : done()));
    try { rmSync(profile, { recursive: true, force: true, maxRetries: 10 }); } catch { /* Windows can hold a file */ }
  };
  return { tab, close };
}

// The share page, started the way the demo does it. Its address holds a key, so it isn't printed.
const server = spawn("python", ["scripts/sc.py", "share", "--no-open"], { stdio: ["ignore", "pipe", "inherit"] });
const browsers = [];
const MINE = [["signup", "Ana"], ["signup", "Me"], ["nosy", "Me"], ["repo-stats", "Me"]];
let backup, safeToRevoke = false;
try {
  const home = await new Promise((done, fail) => {
    server.stdout.on("data", (d) => { const m = String(d).match(/share page: (\S+)/); if (m) done(m[1]); });
    server.once("exit", () => fail(new Error("the share page didn't start (is one already running?)")));
  });
  const appPage = (app) => `${home}&app=${app}`;
  // Removing goes by name, so stop here rather than remove a link this run didn't make.
  for (const [app, name] of MINE)
    if (python("scripts/share.py", "list", app).split(/\r?\n/).some((l) => l.startsWith(`${name} created`) && l.trim().endsWith("active")))
      throw new Error(`${app} already has a working link for ${name}: remove it in the share page first`);
  safeToRevoke = true;
  backup = python("scripts/sc.py", "backup", "signup").split("wrote ")[1].trim();

  const mine = await launch();
  browsers.push(mine);
  const share = await mine.tab();
  async function openApp(app) {
    await share.go(appPage(app));
    await until(`the share page for ${app}`, () => share.run(
      `document.querySelector('nav a.on')?.textContent === '${app}' && !!document.querySelector('input[name=name]')`));
  }
  // Fill in "Add a person" and press the button. how/days: null leaves the page's own choice.
  async function makeLink(app, name, how, days) {
    await openApp(app);
    await share.run(`const f = document.querySelector('form[action="/add"]'); f.name.value = '${name}';
      ${how ? `f.how.value = '${how}';` : ""} ${days ? `f.days.value = '${days}';` : ""}`);
    await share.click("Make their link");
    await until("the new link", () => share.run("!!document.getElementById('link')"));
    return share.run("[document.getElementById('link').value, document.getElementById('code')?.textContent ?? null]");
  }

  // Before recording: three plain links for "Me", each in its own tab.
  const tabs = {};
  for (const app of ["nosy", "repo-stats", "signup"]) {
    const [link, code] = await makeLink(app, "Me", "plain", "1");
    check(`share page makes a plain link for ${app}, with no setup code`, link && !code);
    tabs[app] = await mine.tab();
    await tabs[app].go(link);
  }
  await tabs.signup.sees("Who's coming Friday?");
  check("my signup tab opens", true);

  // 1:45 Ana's link, leaving every choice as it is.
  await openApp("signup");
  check("the form already says Passkey, 7 days, setup code on", await share.run(
    "const f = document.querySelector('form[action=\"/add\"]'); f.how.value === 'passkey' && f.days.value === '7' && !f.nocode.checked"));
  const [link, code] = await makeLink("signup", "Ana");
  check("Ana gets a link and a 6-digit code", link && /^\d{6}$/.test(code));
  await share.cdp("Browser.grantPermissions", { permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"] }).catch(() => {});
  await share.cdp("Page.bringToFront");
  await share.click("Copy");
  check("the Copy button works", await until("Copied", () => share.run("document.getElementById('copy').textContent === 'Copied'"), 5).catch(() => false));
  await share.reload();
  check("reloading the share page doesn't show the link again or add Ana twice", await share.run(
    "!document.getElementById('link') && [...document.querySelectorAll('input[type=hidden][name=name]')].filter(i => i.value === 'Ana').length === 1"));

  // 2:30 Ana, in a private window.
  const ana = await mine.tab(true);
  await ana.cdp("Page.bringToFront");
  await ana.go(link);
  await ana.sees("Set up a passkey");
  check("first visit asks for the code", await ana.run("!!document.getElementById('code')"));
  const wrong = String((Number(code) + 1) % 1e6).padStart(6, "0");
  await ana.run(`document.getElementById('code').value = '${wrong}'`);
  await ana.click("Continue with passkey");
  await ana.sees("wrong code");
  check("a wrong code is refused and makes no passkey", (await ana.passkeys()) === 0);
  await ana.run(`document.getElementById('code').value = '${code}'`);
  await ana.click("Continue with passkey");
  await ana.sees("Who's coming Friday?");
  check("the right code sets up a passkey and opens the app", (await ana.passkeys()) === 1);
  check("the app knows it is Ana", (await ana.text()).includes("You are Ana."));
  await ana.click("I'm coming");
  await ana.sees("Take my name off");
  check("pressing I'm coming adds her", await ana.run("[...document.querySelectorAll('li')].some(l => l.textContent === 'Ana')"));
  await ana.reload();
  await ana.sees("Take my name off");
  check("reload keeps her signed in", true);

  // 3:30 My own tab.
  await tabs.signup.cdp("Page.bringToFront");
  await tabs.signup.reload();
  check("my tab shows Ana after a reload", await tabs.signup.run("[...document.querySelectorAll('li')].some(l => l.textContent === 'Ana')"));

  // Sign-in again with the passkey (what happens after 12 hours, or with cookies cleared).
  await ana.cdp("Page.bringToFront");
  await ana.cdp("Network.clearBrowserCookies");
  await ana.reload();
  await ana.sees("Use the passkey");
  await ana.click("Continue with passkey");
  await ana.sees("Who's coming Friday?");
  check("without the cookie, the same passkey signs her back in", true);

  // A second browser with a fresh profile, holding only the copied link.
  const other = await launch();
  browsers.push(other);
  const stranger = await other.tab();
  await stranger.go(link);
  await stranger.sees("Use the passkey");
  check("a second browser gets no app and no code box", await stranger.run(
    "!document.getElementById('code') && !document.body.innerText.includes('coming Friday') && !document.body.innerText.includes('Ana')"));
  await stranger.click("Continue with passkey");
  const said = await until("the refusal", async () => (await stranger.text()).match(/That didn't work.*/)?.[0], 90).catch(() => "");
  await stranger.reload();
  check("pressing the button there doesn't let it in", !(await stranger.text()).includes("coming Friday"));
  console.log(`     (it said: ${said.slice(0, 60) || "nothing yet, the browser was still waiting for a passkey"})`);

  // 4:00 Who has access, recent visits, Remove.
  await share.cdp("Page.bringToFront");
  await openApp("signup");
  check("share page shows Ana as: passkey, set up", (await share.text()).includes("passkey, set up"));
  const visited = await until("Ana under Recent visits", async () => {
    await share.reload();
    return share.run("[...document.querySelectorAll('tr')].some(r => r.cells[1]?.textContent === 'Ana' && r.cells[2]?.textContent === 'opened')");
  }, 90).catch(() => false);
  check("Recent visits shows Ana opened it", visited);
  const remove = async (name) => {
    await share.run(`[...document.querySelectorAll('form[action="/remove"]')].find(f => f.querySelector('input[name=name]').value === '${name}').querySelector('button').click()`);
    await until(`${name} gone`, () => share.run(
      `document.readyState === 'complete' && !!document.querySelector('input[name=name]') && ![...document.querySelectorAll('form[action="/remove"] input[name=name]')].some(i => i.value === '${name}')`));
  };
  await remove("Ana");
  check("Remove takes Ana off the list", true);
  await ana.reload();
  await ana.sees("No access");
  check("her next reload says No access, passkey and cookie or not", true);

  // 5:45 and 6:45 the other two tabs.
  await tabs.nosy.reload();
  const nosy = await tabs.nosy.text();
  check("nosy reports all three attempts blocked", nosy.split("blocked (").length === 4 && !nosy.includes("GOT THROUGH"));
  await tabs["repo-stats"].reload();
  const stats = await tabs["repo-stats"].text();
  check("repo-stats names api.github.com and shows what was read",
    stats.includes("reads from api.github.com") && stats.includes("nfemmanuel/small-cloud") && stats.includes("Stars:"));

  // Afterwards.
  await tabs.signup.reload();
  if ((await tabs.signup.text()).includes("Take my name off")) {
    await tabs.signup.click("Take my name off");
    await tabs.signup.sees("I'm coming");
  }
  for (const app of ["nosy", "repo-stats", "signup"]) {
    await openApp(app);
    await remove("Me");
    await tabs[app].reload();
    await tabs[app].sees("No access");
    check(`removing Me closes the ${app} tab`, true);
  }
} catch (e) {
  check(`ran to the end (${e.message.replace(/[?&]t=[\w-]+/g, "?t=<token>")})`, false);
} finally {
  // Whatever happened above, no link made here stays alive and the signup list goes back as it was.
  if (safeToRevoke) for (const [app, name] of MINE) python("scripts/share.py", "revoke", app, name);
  if (backup) { python("scripts/sc.py", "restore", "signup", backup); rmSync(backup); }
  for (const b of browsers) await b.close();
  server.kill();
}
console.log(failed ? `${failed} check(s) failed` : "all passed");
process.exit(failed ? 1 : 0);

"""For links made with --passkey: the first visit creates a passkey, later visits must use it.

The link says who you are meant to be. The passkey proves you are on the device that first took it
(or another device your passkey syncs to). A copied link alone gets nowhere after that.
"""
import hashlib
import json
import secrets
import time

from gate import CODE_TRIES, LOCKED, check_code  # ours: shared/gate.py

CHALLENGE_SECONDS, SESSION_SECONDS = 300, 12 * 3600


def _hash(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _json(status, data, **extra):
    return {"statusCode": status, "headers": {"Content-Type": "application/json", "Cache-Control": "no-store"},
            "body": json.dumps(data), **extra}


def passkey_step(table, grant, event, body, verify):
    """Return None when the visitor may go on to the app, otherwise the response to send.

    verify(dict) -> {"ok": bool} is the signature check (passkey/verify.mjs).
    """
    if not grant.get("need_passkey"):
        return None
    cookie_name = "sk_" + grant["token_hash"][:16]
    cookies = dict(c.split("=", 1) for c in event.get("cookies", []) if "=" in c)
    if ("pk_session" in grant and _hash(cookies.get(cookie_name, "")) == grant["pk_session"]
            and time.time() < int(grant["pk_session_until"])):
        return None

    try:
        message = json.loads(body)
        action = message["sc_action"]
    except (ValueError, KeyError, TypeError):
        return _page(grant)
    key = {"token_hash": grant["token_hash"]}

    if action == "start":
        # Making the first passkey needs the setup code. Without it there is no challenge, so no "finish".
        problem = None if "pk_public" in grant else check_code(table, grant, message.get("code"))
        if problem:
            return _json(403, {"error": problem}, sc_log="code-locked" if problem == LOCKED else "wrong-code")
        challenge = secrets.token_urlsafe(32)
        table.update_item(Key=key, UpdateExpression="SET pk_challenge = :c, pk_challenge_until = :u",
                          ExpressionAttributeValues={":c": challenge, ":u": int(time.time()) + CHALLENGE_SECONDS})
        # The name is only needed to make a passkey, so a copied link no longer tells whose it is.
        return _json(200, {"challenge": challenge, "credentialId": grant.get("pk_credential"),
                           **({"name": grant["name"]} if "pk_public" not in grant else {})})

    if action != "finish" or "pk_challenge" not in grant or time.time() > int(grant["pk_challenge_until"]):
        return _json(403, {"error": "start again"})
    registering = "pk_public" not in grant
    if not isinstance(message.get("id"), str):
        return _json(403, {"error": "start again"})
    if not registering and message["id"] != grant["pk_credential"]:
        return _json(403, {"error": "different passkey"})
    response = message.get("response") or {}
    domain = event["requestContext"]["domainName"]
    result = verify({"kind": "register" if registering else "login", "challenge": grant["pk_challenge"],
                     "origin": f"https://{domain}", "rpId": domain, "response": response,
                     "publicKey": grant.get("pk_public")})
    if not result.get("ok"):
        return _json(403, {"error": "passkey not accepted"})

    session = secrets.token_urlsafe(24)
    sets = "SET pk_session = :s, pk_session_until = :u"
    values = {":s": _hash(session), ":u": int(time.time()) + SESSION_SECONDS, ":c": grant["pk_challenge"]}
    condition = "pk_challenge = :c"  # each challenge works once
    if registering:
        sets += ", pk_public = :p, pk_credential = :i"
        values.update({":p": response["publicKey"], ":i": message["id"]})
        condition += " AND attribute_not_exists(pk_public)"  # only one passkey can ever take a link
    try:
        table.update_item(Key=key, UpdateExpression=sets + " REMOVE pk_challenge",
                          ConditionExpression=condition, ExpressionAttributeValues=values)
    except table.meta.client.exceptions.ConditionalCheckFailedException:
        return _json(403, {"error": "start again"})
    return _json(200, {"ok": True}, cookies=[
        f"{cookie_name}={session}; Max-Age={SESSION_SECONDS}; Path=/; Secure; HttpOnly; SameSite=Lax"])


def _page(grant):
    nonce = secrets.token_urlsafe(12)  # lets this one script run and no other
    first = "pk_public" not in grant
    words = ("Set up a passkey so only you can use this link." if first
             else "Use the passkey you set up for this link. If you never set one up, someone else opened "
                  "this link before you: tell the person who sent it, so they can send you a new one.")
    box = ""
    if first and "code_hash" in grant:
        box = ("<p>Type the 6-digit code you were given. It is not part of the link.</p>"
               "<p><input id=code inputmode=numeric autocomplete=one-time-code maxlength=7></p>")
        if int(grant.get("code_tries", 0)) >= CODE_TRIES:
            words, box = f"This link is locked: {LOCKED}.", ""
    body = ("<!doctype html><meta name=viewport content='width=device-width'><title>Confirm it's you</title>"
            "<body style='font-family:sans-serif;max-width:640px;margin:2em auto;padding:0 1em'>"
            f"<h1>Confirm it's you</h1><p>{words}</p>{box}<button id=go>Continue with passkey</button><p id=msg></p>"
            f"<script nonce='{nonce}'>{SCRIPT}</script>")
    return {"statusCode": 200, "body": body, "headers": {
        "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; "
                                   "style-src 'unsafe-inline'; frame-ancestors 'none'"}}


# Runs in the visitor's browser. navigator.credentials is the browser's built-in passkey API.
SCRIPT = """
const decode = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const encode = a => btoa(String.fromCharCode(...new Uint8Array(a))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
async function call(message) {
  const r = await fetch(location.href, {method:'POST', body: JSON.stringify(message)});
  const data = await r.json();
  if (!r.ok) throw new Error(data.error);
  return data;
}
document.getElementById('go').onclick = async () => {
  try {
    const box = document.getElementById('code');
    const s = await call({sc_action:'start', code: box ? box.value : ''});
    let made, response;
    if (s.credentialId) {
      made = await navigator.credentials.get({publicKey:{challenge: decode(s.challenge), userVerification:'required',
        allowCredentials:[{type:'public-key', id: decode(s.credentialId)}]}});
      response = {clientDataJSON: encode(made.response.clientDataJSON),
        authenticatorData: encode(made.response.authenticatorData), signature: encode(made.response.signature)};
    } else {
      made = await navigator.credentials.create({publicKey:{challenge: decode(s.challenge), rp:{name:'small-cloud'},
        user:{id: crypto.getRandomValues(new Uint8Array(16)), name: s.name, displayName: s.name},
        pubKeyCredParams:[{type:'public-key', alg:-7}, {type:'public-key', alg:-257}],
        authenticatorSelection:{userVerification:'required', residentKey:'preferred'}}});
      response = {clientDataJSON: encode(made.response.clientDataJSON),
        authenticatorData: encode(made.response.getAuthenticatorData()), publicKey: encode(made.response.getPublicKey())};
    }
    await call({sc_action:'finish', id: made.id, response});
    location.reload();
  } catch (e) {
    document.getElementById('msg').textContent = "That didn't work: " + e.message;
  }
};
"""

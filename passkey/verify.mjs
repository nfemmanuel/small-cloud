// Checks what a browser sends back after a passkey prompt. Only Node's built-in crypto.
// The gateway (Python) keeps the state; this function just answers yes or no.
import { createHash, createPublicKey, verify } from "node:crypto";

const bytes = (text) => Buffer.from(text ?? "", "base64url");
const sha256 = (data) => createHash("sha256").update(data).digest();
const no = (why) => ({ ok: false, why });

export function check({ kind, challenge, origin, rpId, response, publicKey }) {
  const clientData = bytes(response.clientDataJSON);
  const client = JSON.parse(clientData);
  // The browser writes these three. They stop a reply made for another request or another site.
  if (client.type !== (kind === "register" ? "webauthn.create" : "webauthn.get")) return no("wrong type");
  if (client.challenge !== challenge) return no("wrong challenge");
  if (client.origin !== origin) return no("wrong site");

  // The authenticator writes these: which site the key is for, then a byte of flags.
  const auth = bytes(response.authenticatorData);
  if (auth.length < 37 || !auth.subarray(0, 32).equals(sha256(rpId))) return no("key is for another site");
  if ((auth[32] & 0x05) !== 0x05) return no("person was not verified"); // 0x01 present, 0x04 verified

  const key = createPublicKey({
    key: bytes(kind === "register" ? response.publicKey : publicKey), format: "der", type: "spki",
  });
  if (kind === "register") return { ok: true }; // first use: this is the key we will trust
  const signed = Buffer.concat([auth, sha256(clientData)]);
  return verify("sha256", signed, key, bytes(response.signature)) ? { ok: true } : no("bad signature");
}

export const handler = async (event) => {
  try {
    return check(event);
  } catch {
    return no("unreadable data");
  }
};

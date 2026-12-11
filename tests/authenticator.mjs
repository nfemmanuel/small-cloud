// A passkey made in software, for tests: builds the same replies a browser and phone would send.
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";

const sha256 = (data) => createHash("sha256").update(data).digest();
const text = (data) => Buffer.from(data).toString("base64url");

export function authenticator() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spki = text(publicKey.export({ format: "der", type: "spki" }));
  return {
    id: text(randomBytes(16)),
    publicKey: spki,
    // kind is "register" or "login". flags 0x05 means: person present and verified.
    reply(kind, { challenge, origin, rpId, flags = 0x05, type = kind === "register" ? "webauthn.create" : "webauthn.get" }) {
      const clientData = Buffer.from(JSON.stringify({ type, challenge, origin }));
      const auth = Buffer.concat([sha256(rpId), Buffer.from([flags, 0, 0, 0, 0])]);
      const response = { clientDataJSON: text(clientData), authenticatorData: text(auth) };
      if (kind === "register") response.publicKey = spki;
      else response.signature = text(sign("sha256", Buffer.concat([auth, sha256(clientData)]), privateKey));
      return response;
    },
  };
}

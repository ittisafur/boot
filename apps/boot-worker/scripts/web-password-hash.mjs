// Setup helper: prints a WEB_PASSWORD_HASH value. Password is read from stdin (never argv).
//   printf '%s' 'my password' | node --experimental-strip-types scripts/web-password-hash.mjs [iterations=100000]
// Note: Cloudflare Workers' WebCrypto rejects PBKDF2 iterations above 100000, so use <= 100000 for the deployed Worker.
import { pbkdf2Hash } from "../../../packages/otp/src/pbkdf2.ts";

const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const pw = Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
if (!pw) { console.error("empty password on stdin"); process.exit(2); }
console.log(await pbkdf2Hash(pw, Number(process.argv[2] ?? 100000)));

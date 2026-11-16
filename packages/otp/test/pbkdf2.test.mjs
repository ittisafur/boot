// Unit assertions for pbkdf2Hash/pbkdf2Verify. Run: node --experimental-strip-types packages/otp/test/pbkdf2.test.mjs
import { pbkdf2Hash, pbkdf2Verify } from "../src/pbkdf2.ts";

let fail = 0;
const eq = (name, a, b) => {
  if (a === b) console.log(`PASS pbkdf2 ${name} (${a})`);
  else { console.log(`FAIL pbkdf2 ${name} (got ${a}, want ${b})`); fail = 1; }
};

const h = await pbkdf2Hash("correct horse", 1000);
eq("format", /^pbkdf2-sha256\$1000\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$/.test(h), true);
eq("correct password", await pbkdf2Verify("correct horse", h), true);
eq("wrong password", await pbkdf2Verify("correct horsf", h), false);
eq("empty password", await pbkdf2Verify("", h), false);
eq("salts differ", (await pbkdf2Hash("x", 10)) !== (await pbkdf2Hash("x", 10)), true);
eq("unset", await pbkdf2Verify("x", undefined), false);
eq("empty string", await pbkdf2Verify("x", ""), false);
eq("garbage", await pbkdf2Verify("x", "nonsense"), false);
eq("wrong scheme", await pbkdf2Verify("correct horse", h.replace("pbkdf2-sha256", "pbkdf2-sha1")), false);
eq("iterations over cap", await pbkdf2Verify("correct horse", h.replace("$1000$", "$600001$")), false);
eq("iterations zero", await pbkdf2Verify("correct horse", h.replace("$1000$", "$0$")), false);
eq("iterations non-numeric", await pbkdf2Verify("correct horse", h.replace("$1000$", "$abc$")), false);
eq("tampered iterations", await pbkdf2Verify("correct horse", h.replace("$1000$", "$1001$")), false);
eq("bad base64", await pbkdf2Verify("correct horse", h.replace(/\$[^$]+$/, "$!!!")), false);
eq("extra field", await pbkdf2Verify("correct horse", h + "$x"), false);
let threw = false;
try { await pbkdf2Hash("x", 600001); } catch { threw = true; }
eq("hash rejects iterations over cap", threw, true);
process.exit(fail);

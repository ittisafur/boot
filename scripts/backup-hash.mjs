// Test/ops helper: salted backup-phrase hashes, same definition as the worker.
//   node scripts/backup-hash.mjs hash <saltHex> <phrase>   -> hex sha256(saltHex + ":" + normalised phrase)
//   node scripts/backup-hash.mjs json <phrase>...          -> body for PUT /otp-backup-codes (random salts)
import { createHash, randomBytes } from "node:crypto";

const norm = (s) => s.trim().toLowerCase().replace(/[ _-]+/g, "-");
const hash = (salt, phrase) => createHash("sha256").update(`${salt}:${norm(phrase)}`, "utf8").digest("hex");

const [mode, ...rest] = process.argv.slice(2);
if (mode === "hash") {
  console.log(hash(rest[0], rest[1]));
} else if (mode === "json") {
  const codes = rest.map((p) => {
    const salt = randomBytes(16).toString("hex");
    return { salt, hash: hash(salt, p) };
  });
  console.log(JSON.stringify({ codes }));
} else {
  console.error("usage: backup-hash.mjs hash <saltHex> <phrase> | json <phrase>...");
  process.exit(2);
}

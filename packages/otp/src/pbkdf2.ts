// Password hashes: `pbkdf2-sha256$<iterations>$<saltB64>$<hashB64>` (standard base64, 32-byte derived key).
const enc = new TextEncoder();
export const PBKDF2_MAX_ITERATIONS = 600_000;
const DK_BYTES = 32;

const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
function unb64(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null;
  try {
    return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

async function derive(password: string, salt: Uint8Array, iterations: number, bytes: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, bytes * 8));
}

/** Builds a stored hash string with a random 16-byte salt. */
export async function pbkdf2Hash(password: string, iterations: number): Promise<string> {
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > PBKDF2_MAX_ITERATIONS) throw new Error("bad iterations");
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2-sha256$${iterations}$${b64(salt)}$${b64(await derive(password, salt, iterations, DK_BYTES))}`;
}

/**
 * Constant-time verify. Fails closed (false, never throws) when `stored` is unset,
 * malformed, has iterations outside 1..600000, or the runtime refuses the work factor.
 */
export async function pbkdf2Verify(password: string, stored: string | undefined): Promise<boolean> {
  try {
    const parts = stored?.split("$");
    if (!parts || parts.length !== 4 || parts[0] !== "pbkdf2-sha256" || !/^\d{1,7}$/.test(parts[1])) return false;
    const iterations = Number(parts[1]);
    const salt = unb64(parts[2]);
    const want = unb64(parts[3]);
    if (iterations < 1 || iterations > PBKDF2_MAX_ITERATIONS || !salt || salt.length < 8 || !want || want.length < 16) return false;
    const got = await derive(password, salt, iterations, want.length);
    let diff = 0;
    for (let i = 0; i < want.length; i++) diff |= want[i] ^ got[i];
    return diff === 0;
  } catch {
    return false;
  }
}

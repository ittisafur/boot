// Pure helper (no Workers imports) so it can be unit-tested under plain node.

function parseV4(s: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.every((n) => n <= 255) ? o : null;
}

/** Parses an IPv6 literal into eight 16-bit groups, or null. */
function parseV6(input: string): number[] | null {
  let s = input.split("%")[0]; // drop zone id
  if (!s.includes(":")) return null;
  // embedded IPv4 tail (::ffff:1.2.3.4) -> two hextets
  const last = s.slice(s.lastIndexOf(":") + 1);
  if (last.includes(".")) {
    const v4 = parseV4(last);
    if (!v4) return null;
    s = s.slice(0, s.lastIndexOf(":") + 1) + ((v4[0] << 8) | v4[1]).toString(16) + ":" + ((v4[2] << 8) | v4[3]).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const toGroups = (p: string): string[] | null => (p === "" ? [] : p.split(":"));
  const head = toGroups(halves[0])!;
  const tail = halves.length === 2 ? toGroups(halves[1])! : [];
  const all = [...head, ...tail];
  if (!all.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  let groups: string[];
  if (halves.length === 2) {
    const fill = 8 - all.length;
    if (fill < 1) return null; // "::" must stand for at least one group
    groups = [...head, ...Array(fill).fill("0"), ...tail];
  } else {
    if (all.length !== 8) return null;
    groups = all;
  }
  return groups.map((g) => parseInt(g, 16));
}

/**
 * Rate-limit key for a client address: IPv6 -> its /64 prefix, IPv4-mapped IPv6
 * -> the IPv4, IPv4 -> the full address, empty/unparseable -> "local".
 * A /64 is what one subscriber typically controls, so rotating inside it must
 * not reset a counter.
 */
export function clientKey(ip: string | null | undefined): string {
  const s = (ip ?? "").trim();
  if (!s) return "local";
  const v4 = parseV4(s);
  if (v4) return v4.join(".");
  const g = parseV6(s);
  if (!g) return "local";
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return [g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255].join(".");
  }
  return g.slice(0, 4).map((x) => x.toString(16)).join(":") + "::/64";
}

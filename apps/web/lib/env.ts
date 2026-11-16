import { getCloudflareContext } from "@opennextjs/cloudflare";

type Key = "BOOT_TOKEN" | "BOOT_API_URL" | "SESSION_SECRET";

/** Worker env first (secrets/vars), then process.env (next dev/build). Server only. */
export function envVar(key: Key): string | undefined {
  try {
    const v = (getCloudflareContext().env as unknown as Record<string, unknown>)[key];
    if (typeof v === "string" && v) return v;
  } catch {
    /* no Cloudflare context (e.g. during build) */
  }
  return process.env[key] || undefined;
}

// Worker bindings/secrets/vars used by boot-web. BOOT_TOKEN and SESSION_SECRET are secrets.
interface CloudflareEnv {
  ASSETS: Fetcher;
  BOOT_TOKEN?: string;
  BOOT_API_URL?: string;
  SESSION_SECRET?: string;
}
